use std::collections::{HashMap, VecDeque};

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum AlertMetricType {
    BlockRate,
    ErrorRate,
    AllowRate,
    TotalCalls,
    KillSwitchActivated,
    JudgeUnavailable,
    /// Binding-scoped health alarm (any route binding unhealthy).
    ProviderUnhealthy,
    /// Judge-chain-scoped health alarm (only `judge:` keys in health history).
    JudgeProviderUnavailable,
    LicenseExpiryApproaching,
    ConfigChangeDetected,
    CircuitBreakerTripped,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ComparisonOperator {
    GreaterThan,
    LessThan,
    GreaterOrEqual,
    LessOrEqual,
}

impl ComparisonOperator {
    pub fn evaluate(&self, value: f64, threshold: f64) -> bool {
        match self {
            ComparisonOperator::GreaterThan => value > threshold,
            ComparisonOperator::LessThan => value < threshold,
            ComparisonOperator::GreaterOrEqual => value >= threshold,
            ComparisonOperator::LessOrEqual => value <= threshold,
        }
    }
}

// Keep established two-decimal messages when exact, but do not round away
// a meaningful threshold or a value close to a comparison boundary.
fn alert_value_text(value: f64) -> String {
    let rounded = format!("{value:.2}");
    if rounded.parse::<f64>().ok() == Some(value) {
        rounded
    } else {
        value.to_string()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertChannel {
    History,
    Log,
    Email,
    Webhook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AlertStatus {
    Firing,
    Resolved,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub enabled: bool,
    pub metric_type: AlertMetricType,
    pub comparison: ComparisonOperator,
    pub threshold: f64,
    pub evaluation_window_seconds: u64,
    pub cooldown_seconds: u64,
    #[serde(default = "default_alert_channels")]
    pub channels: Vec<AlertChannel>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertEvent {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub metric_type: AlertMetricType,
    pub metric_value: f64,
    pub threshold: f64,
    pub comparison: String,
    pub triggered_at: i64,
    #[serde(default)]
    pub resolved_at: Option<i64>,
    pub status: AlertStatus,
    pub message: String,
    /// The cron job or uptime endpoint a subject alert is about, so a channel
    /// can tell two subjects of one rule apart (PagerDuty's dedup key).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
}

fn default_alert_channels() -> Vec<AlertChannel> {
    vec![AlertChannel::History, AlertChannel::Log]
}

const DEFAULT_HIGH_BLOCK_RATE_ID: &str = "default_high_block_rate";
const DEFAULT_HIGH_ERROR_RATE_ID: &str = "default_high_error_rate";
const DEFAULT_KILL_SWITCH_ACTIVATED_ID: &str = "default_kill_switch_activated";
const DEFAULT_CIRCUIT_BREAKER_TRIPPED_ID: &str = "default_circuit_breaker_tripped";
/// Subject events waiting for the alert evaluator to deliver them.
/// Retired default-rule id (replaced 2026-08-26 by
/// `default_provider_unhealthy` + `default_judge_provider_unavailable`);
/// kept documented because stored user configs may still reference it.
#[allow(
    dead_code,
    reason = "documents the retired id; stored user configs may still reference it"
)]
const RETIRED_JUDGE_UNAVAILABLE_ID: &str = "default_judge_unavailable";
const DEFAULT_PROVIDER_UNHEALTHY_ID: &str = "default_provider_unhealthy";
const DEFAULT_JUDGE_PROVIDER_UNAVAILABLE_ID: &str = "default_judge_provider_unavailable";

pub fn default_alert_rules() -> Vec<AlertRule> {
    vec![
        AlertRule {
            id: DEFAULT_HIGH_BLOCK_RATE_ID.to_string(),
            name: "High Block Rate".to_string(),
            description: Some("Block rate exceeds 50% over the evaluation window".to_string()),
            enabled: true,
            metric_type: AlertMetricType::BlockRate,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.50,
            evaluation_window_seconds: 300,
            cooldown_seconds: 300,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_HIGH_ERROR_RATE_ID.to_string(),
            name: "High Error Rate".to_string(),
            description: Some("Error rate exceeds 10% over the evaluation window".to_string()),
            enabled: true,
            metric_type: AlertMetricType::ErrorRate,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.10,
            evaluation_window_seconds: 300,
            cooldown_seconds: 300,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_KILL_SWITCH_ACTIVATED_ID.to_string(),
            name: "Kill Switch Activated".to_string(),
            description: Some("Emergency kill switch is active".to_string()),
            enabled: true,
            metric_type: AlertMetricType::KillSwitchActivated,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 0,
            cooldown_seconds: 1800,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_CIRCUIT_BREAKER_TRIPPED_ID.to_string(),
            name: "Circuit Breaker Tripped".to_string(),
            description: Some("Circuit breaker was tripped due to repeated tool calls".to_string()),
            enabled: true,
            metric_type: AlertMetricType::CircuitBreakerTripped,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 0,
            cooldown_seconds: 1800,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_PROVIDER_UNHEALTHY_ID.to_string(),
            name: "Provider Unhealthy".to_string(),
            description: Some(
                "One or more provider bindings report unhealthy status (names in message)"
                    .to_string(),
            ),
            enabled: true,
            metric_type: AlertMetricType::ProviderUnhealthy,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 600,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_JUDGE_PROVIDER_UNAVAILABLE_ID.to_string(),
            name: "Judge Provider Unavailable".to_string(),
            description: Some(
                "One or more judge providers report unhealthy status (names in message)"
                    .to_string(),
            ),
            enabled: true,
            metric_type: AlertMetricType::JudgeProviderUnavailable,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 600,
            channels: default_alert_channels(),
        },
    ]
}

pub struct AlertStore {
    rules: Vec<AlertRule>,
    history: VecDeque<AlertEvent>,
    last_fired: HashMap<String, i64>,
    last_resolved: HashMap<String, i64>,
    max_history: usize,
}

impl AlertStore {
    pub fn new() -> Self {
        Self {
            rules: default_alert_rules(),
            history: VecDeque::with_capacity(1000),
            last_fired: HashMap::new(),
            last_resolved: HashMap::new(),
            max_history: 1000,
        }
    }

    pub fn with_capacity(max_history: usize) -> Self {
        Self {
            rules: default_alert_rules(),
            history: VecDeque::with_capacity(max_history),
            last_fired: HashMap::new(),
            last_resolved: HashMap::new(),
            max_history,
        }
    }

    /// Apply only builtin Email/Webhook delivery preferences.
    pub fn apply_config_rules(&mut self, configured: &[AlertRule]) {
        let mut rules = default_alert_rules();
        for preference in configured {
            if let Some(rule) = rules.iter_mut().find(|rule| rule.id == preference.id) {
                rule.channels = vec![AlertChannel::History, AlertChannel::Log];
                for channel in [AlertChannel::Email, AlertChannel::Webhook] {
                    if preference.channels.contains(&channel) {
                        rule.channels.push(channel);
                    }
                }
            }
        }
        self.rules = rules;
    }
    pub fn stored_rules(&self) -> &[AlertRule] {
        &self.rules
    }
    pub fn get_rules(&self) -> &[AlertRule] {
        &self.rules
    }

    pub fn get_history(&self) -> Vec<&AlertEvent> {
        self.history.iter().collect()
    }

    pub fn evaluate_metric(
        &mut self,
        metric_type: &AlertMetricType,
        metric_value: f64,
        now_unix: i64,
    ) -> Option<AlertEvent> {
        self.evaluate_metric_with_detail(metric_type, metric_value, now_unix, None)
    }

    /// Same as [`Self::evaluate_metric`], but appends `detail` (e.g. the
    /// unhealthy binding names) to the fired event's message and log line.
    pub fn evaluate_metric_with_detail(
        &mut self,
        metric_type: &AlertMetricType,
        metric_value: f64,
        now_unix: i64,
        detail: Option<&str>,
    ) -> Option<AlertEvent> {
        self.evaluate_selected_metric(None, metric_type, metric_value, now_unix, detail)
    }

    /// Evaluate one rule against its own window's aggregate. The evaluator
    /// must not feed a 60-second snapshot to another rule configured for 5m.
    pub fn evaluate_rule_metric(
        &mut self,
        rule_id: &str,
        metric_type: &AlertMetricType,
        metric_value: f64,
        now_unix: i64,
    ) -> Option<AlertEvent> {
        self.evaluate_selected_metric(Some(rule_id), metric_type, metric_value, now_unix, None)
    }

    fn evaluate_selected_metric(
        &mut self,
        rule_id: Option<&str>,
        metric_type: &AlertMetricType,
        metric_value: f64,
        now_unix: i64,
        detail: Option<&str>,
    ) -> Option<AlertEvent> {
        let rules = &self.rules;
        for rule in rules {
            if rule_id.is_some_and(|id| id != rule.id) || !rule.enabled {
                continue;
            }
            if &rule.metric_type != metric_type {
                continue;
            }

            let is_active = rule.comparison.evaluate(metric_value, rule.threshold);

            let was_previously_fired = self.last_fired.contains_key(&rule.id);
            let last_resolved_at = self.last_resolved.get(&rule.id).copied();
            let was_previously_resolved = last_resolved_at
                .and_then(|resolved| {
                    self.last_fired
                        .get(&rule.id)
                        .map(|fired| resolved >= *fired)
                })
                .unwrap_or(false);
            let is_already_resolved =
                was_previously_resolved || (!was_previously_fired && last_resolved_at.is_some());

            let in_cooldown = self.last_fired.get(&rule.id).is_some_and(|last| {
                let elapsed = now_unix.saturating_sub(*last);
                elapsed < rule.cooldown_seconds as i64
            });

            if is_active {
                if in_cooldown {
                    continue;
                }

                let event = AlertEvent {
                    id: Uuid::new_v4().to_string(),
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    metric_type: rule.metric_type,
                    metric_value,
                    threshold: rule.threshold,
                    comparison: format!("{:?}", rule.comparison),
                    triggered_at: now_unix,
                    resolved_at: None,
                    status: AlertStatus::Firing,
                    message: {
                        let base = format!(
                            "{} {} {} (threshold: {})",
                            rule.name,
                            match rule.comparison {
                                ComparisonOperator::GreaterThan => ">",
                                ComparisonOperator::LessThan => "<",
                                ComparisonOperator::GreaterOrEqual => ">=",
                                ComparisonOperator::LessOrEqual => "<=",
                            },
                            alert_value_text(metric_value),
                            alert_value_text(rule.threshold)
                        );
                        match detail {
                            Some(detail_text) if !detail_text.trim().is_empty() => {
                                format!("{base}: {detail_text}")
                            }
                            _ => base,
                        }
                    },
                    subject: None,
                };

                self.last_fired.insert(rule.id.clone(), now_unix);
                // A fresh firing starts a new episode, even when zero cooldown
                // permits multiple transitions within one timestamp second.
                self.last_resolved.remove(&rule.id);

                if rule.channels.contains(&AlertChannel::Log) {
                    tracing::warn!(
                        "ALERT FIRING: rule={}, metric_value={:.2}, threshold={:.2}, detail={}",
                        rule.name,
                        metric_value,
                        rule.threshold,
                        detail.unwrap_or("-")
                    );
                }

                self.history.push_back(event.clone());
                self.prune_history();

                return Some(event);
            }

            if was_previously_fired && !is_already_resolved {
                let event = AlertEvent {
                    id: Uuid::new_v4().to_string(),
                    rule_id: rule.id.clone(),
                    rule_name: rule.name.clone(),
                    metric_type: rule.metric_type,
                    metric_value,
                    threshold: rule.threshold,
                    comparison: format!("{:?}", rule.comparison),
                    triggered_at: now_unix,
                    resolved_at: Some(now_unix),
                    status: AlertStatus::Resolved,
                    message: {
                        let base = format!(
                            "{} resolved: value {} is no longer {} threshold {}",
                            rule.name,
                            alert_value_text(metric_value),
                            match rule.comparison {
                                ComparisonOperator::GreaterThan => "above",
                                ComparisonOperator::GreaterOrEqual => "at or above",
                                ComparisonOperator::LessThan => "below",
                                ComparisonOperator::LessOrEqual => "at or below",
                            },
                            alert_value_text(rule.threshold)
                        );
                        // A kill-switch resolve names the source that went off.
                        // The health metrics pass no detail when they resolve,
                        // so their text is unchanged.
                        match detail {
                            Some(detail_text) if !detail_text.trim().is_empty() => {
                                format!("{base}: {detail_text}")
                            }
                            _ => base,
                        }
                    },
                    subject: None,
                };

                self.last_resolved.insert(rule.id.clone(), now_unix);

                if rule.channels.contains(&AlertChannel::Log) {
                    tracing::info!(
                        "ALERT RESOLVED: rule={}, metric_value={:.2}, threshold={:.2}",
                        rule.name,
                        metric_value,
                        rule.threshold
                    );
                }

                self.history.push_back(event.clone());
                self.prune_history();

                return Some(event);
            }
        }

        None
    }

    pub fn prune_history(&mut self) {
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }

    /// Quietly close the latest fixed system warning; append no resolve event.
    pub fn resolve_retired_judge_warning(
        &mut self,
        field: crate::config::retired_judge::RetiredJudgeField,
        now: i64,
    ) {
        if let Some(event) = self
            .history
            .iter_mut()
            .rev()
            .find(|event| event.rule_id == field.warning_rule_id())
            && event.status == AlertStatus::Firing
        {
            event.status = AlertStatus::Resolved;
            event.resolved_at = Some(now);
        }
    }

    pub fn record_event(&mut self, event: AlertEvent) {
        self.history.push_back(event);
        self.prune_history();
    }

    pub fn get_owned_history(&self) -> Vec<AlertEvent> {
        self.history.iter().cloned().collect()
    }

    pub fn update_rule(&mut self, id: &str, rule: AlertRule) -> Result<(), String> {
        let baseline = default_alert_rules()
            .into_iter()
            .find(|rule| rule.id == id)
            .ok_or_else(|| "Unknown builtin alert rule".to_owned())?;
        let mut shape = rule.clone();
        shape.channels = baseline.channels.clone();
        if shape != baseline || rule.id != id {
            return Err("Only Email/Webhook delivery can change".into());
        }
        let existing = self
            .rules
            .iter_mut()
            .find(|existing| existing.id == id)
            .ok_or_else(|| "Unknown builtin alert rule".to_owned())?;
        existing.channels = vec![AlertChannel::History, AlertChannel::Log];
        for channel in [AlertChannel::Email, AlertChannel::Webhook] {
            if rule.channels.contains(&channel) {
                existing.channels.push(channel);
            }
        }
        Ok(())
    }
}

impl Default for AlertStore {
    fn default() -> Self {
        Self::new()
    }
}

impl AlertStore {
    /// Read access to the active rule set (diagnostics/testing).
    pub fn rules(&self) -> &[AlertRule] {
        self.get_rules()
    }
}

#[cfg(test)]
mod free_tests {
    use super::*;
    #[test]
    fn builtin_block_alert_fires_cools_and_resolves() {
        let mut store = AlertStore::new();
        let fired = store
            .evaluate_metric(&AlertMetricType::BlockRate, 0.75, 1000)
            .unwrap();
        assert_eq!(fired.status, AlertStatus::Firing);
        assert!(
            store
                .evaluate_metric(&AlertMetricType::BlockRate, 0.75, 1001)
                .is_none()
        );
        let resolved = store
            .evaluate_metric(&AlertMetricType::BlockRate, 0.0, 1002)
            .unwrap();
        assert_eq!(resolved.status, AlertStatus::Resolved);
        assert_eq!(store.get_history().len(), 2);
    }
    #[test]
    fn builtin_delivery_toggles_preserve_fixed_rule_and_internal_channels() {
        let mut store = AlertStore::new();
        let original = store.get_rules()[0].clone();
        let mut delivery = original.clone();
        delivery.channels.push(AlertChannel::Email);
        store.update_rule(&original.id, delivery).unwrap();
        assert!(
            store.get_rules()[0]
                .channels
                .contains(&AlertChannel::History)
        );
        assert!(store.get_rules()[0].channels.contains(&AlertChannel::Email));
        let mut changed = original.clone();
        changed.threshold = 0.1;
        assert!(store.update_rule(&original.id, changed).is_err());
        assert_eq!(store.get_rules()[0].threshold, original.threshold);
    }
}
