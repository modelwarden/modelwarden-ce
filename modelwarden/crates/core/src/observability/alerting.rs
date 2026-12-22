use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Hash)]
pub enum AlertMetricType {
    BlockRate,
    AskRate,
    ErrorRate,
    AllowRate,
    TotalCalls,
    KillSwitchActivated,
    AnomalyBlockRate,
    AnomalyErrorRate,
    AnomalyLatency,
    AnomalyScore,
    UptimeEndpointDown,
    UptimePercentageLow,
    CronJobAlert,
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
        // R51-A1: Guard against NaN / Infinity comparisons.
        if !value.is_finite() || !threshold.is_finite() {
            return false;
        }
        match self {
            ComparisonOperator::GreaterThan => value > threshold,
            ComparisonOperator::LessThan => value < threshold,
            ComparisonOperator::GreaterOrEqual => value >= threshold,
            ComparisonOperator::LessOrEqual => value <= threshold,
        }
    }
}

/// R51-A2: Strip control characters (replacing CR/LF/TAB with space) and bound length.
fn sanitize_alert_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(512));
    for ch in raw.chars().take(512) {
        if matches!(ch, '\r' | '\n' | '\t') {
            out.push(' ');
        } else if !ch.is_control() {
            out.push(ch);
        }
    }
    out
}

const MAX_ALERT_MAP_ENTRIES: usize = 1024;
const MAX_ALERT_RULES: usize = 256 + 12;

/// Compare cooldown elapsed time in `i128` so `cooldown_seconds >= 2^63` never
/// wraps negative via `as i64`.
fn is_in_cooldown(now_unix: i64, last_fired: i64, cooldown_seconds: u64) -> bool {
    i128::from(now_unix) - i128::from(last_fired) < i128::from(cooldown_seconds)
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
    Slack,
    Discord,
    Webhook,
    PagerDuty,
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
pub const DEFAULT_HIGH_ASK_RATE_ID: &str = "default_high_ask_rate";
const DEFAULT_HIGH_ERROR_RATE_ID: &str = "default_high_error_rate";
const DEFAULT_KILL_SWITCH_ACTIVATED_ID: &str = "default_kill_switch_activated";
const DEFAULT_CIRCUIT_BREAKER_TRIPPED_ID: &str = "default_circuit_breaker_tripped";
pub const DEFAULT_CRON_JOB_ALERT_ID: &str = "default_cron_job_alert";
pub const DEFAULT_UPTIME_ENDPOINT_DOWN_ID: &str = "default_uptime_endpoint_down";
pub const DEFAULT_UPTIME_PERCENTAGE_LOW_ID: &str = "default_uptime_percentage_low";
/// Subject events waiting for the alert evaluator to deliver them.
const MAX_PENDING_DISPATCH: usize = 256;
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
            id: DEFAULT_HIGH_ASK_RATE_ID.to_string(),
            name: "High Ask Rate".to_string(),
            description: Some("Ask rate exceeds 50% over the evaluation window".to_string()),
            enabled: true,
            metric_type: AlertMetricType::AskRate,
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
            id: DEFAULT_CRON_JOB_ALERT_ID.to_string(),
            name: "Cron Job Alert".to_string(),
            description: Some("A background job was missed, delayed, or failed".to_string()),
            enabled: true,
            metric_type: AlertMetricType::CronJobAlert,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 300,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_UPTIME_ENDPOINT_DOWN_ID.to_string(),
            name: "Uptime Endpoint Down".to_string(),
            description: Some(
                "A monitored endpoint stopped answering (name in message)".to_string(),
            ),
            enabled: true,
            metric_type: AlertMetricType::UptimeEndpointDown,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 600,
            channels: default_alert_channels(),
        },
        AlertRule {
            id: DEFAULT_UPTIME_PERCENTAGE_LOW_ID.to_string(),
            name: "Uptime Percentage Low".to_string(),
            description: Some(
                "A monitored endpoint's uptime fell below the threshold (name in message)"
                    .to_string(),
            ),
            enabled: true,
            metric_type: AlertMetricType::UptimePercentageLow,
            comparison: ComparisonOperator::LessThan,
            threshold: 0.8,
            evaluation_window_seconds: 60,
            cooldown_seconds: 600,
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
    baseline_rules: Vec<AlertRule>,
    authored_rules_policy: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    history: VecDeque<AlertEvent>,
    last_fired: HashMap<String, i64>,
    last_resolved: HashMap<String, i64>,
    max_history: usize,
    /// Last firing per (rule id, subject) for subject events (cron jobs,
    /// uptime endpoints), so each subject has its own cooldown.
    subject_fired: HashMap<(String, String), i64>,
    /// The state each (rule id, subject) is alerting in, until it resolves.
    subject_open: HashMap<(String, String), String>,
    /// Subject and metric events recorded here awaiting notification delivery.
    pending_dispatch: VecDeque<(AlertEvent, Vec<AlertChannel>)>,
    /// Count of pending dispatch events evicted due to queue saturation (O-6).
    dropped_dispatch_count: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AlertStoreCheckpoint {
    pub history: Vec<AlertEvent>,
    pub last_fired: HashMap<String, i64>,
    pub last_resolved: HashMap<String, i64>,
    pub subject_fired: Vec<(String, String, i64)>,
    pub subject_open: Vec<(String, String, String)>,
}

impl AlertStore {
    pub fn new() -> Self {
        Self {
            rules: default_alert_rules(),
            baseline_rules: default_alert_rules(),
            authored_rules_policy: None,
            history: VecDeque::with_capacity(1000),
            last_fired: HashMap::new(),
            last_resolved: HashMap::new(),
            max_history: 1000,
            subject_fired: HashMap::new(),
            subject_open: HashMap::new(),
            pending_dispatch: VecDeque::new(),
            dropped_dispatch_count: 0,
        }
    }

    pub fn with_capacity(max_history: usize) -> Self {
        Self {
            rules: default_alert_rules(),
            baseline_rules: default_alert_rules(),
            authored_rules_policy: None,
            history: VecDeque::with_capacity(max_history),
            last_fired: HashMap::new(),
            last_resolved: HashMap::new(),
            max_history,
            subject_fired: HashMap::new(),
            subject_open: HashMap::new(),
            pending_dispatch: VecDeque::new(),
            dropped_dispatch_count: 0,
        }
    }

    /// Apply authored rules over built-in defaults without discarding alert
    /// history or cooldowns for rules that still exist. An empty legacy config
    /// keeps all built-ins. Deleted authored rules stop being evaluated.
    pub fn apply_config_rules(&mut self, configured: &[AlertRule]) {
        let mut rules = default_alert_rules();
        for rule in configured {
            if let Some(existing) = rules.iter_mut().find(|existing| existing.id == rule.id) {
                *existing = rule.clone();
            } else if rules.len() < MAX_ALERT_RULES {
                rules.push(rule.clone());
            } else {
                tracing::warn!(
                    rule_id = %sanitize_alert_text(&rule.id),
                    cap = MAX_ALERT_RULES,
                    "alert rule cap reached; ignoring additional configured rule"
                );
            }
        }
        self.last_fired
            .retain(|id, _| rules.iter().any(|rule| &rule.id == id));
        self.last_resolved
            .retain(|id, _| rules.iter().any(|rule| &rule.id == id));
        self.subject_fired
            .retain(|(id, _), _| rules.iter().any(|rule| &rule.id == id));
        self.subject_open
            .retain(|(id, _), _| rules.iter().any(|rule| &rule.id == id));
        self.rules = rules;
    }

    pub fn add_rule(&mut self, rule: AlertRule) {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == rule.id) {
            *existing = rule;
        } else if self.rules.len() < MAX_ALERT_RULES {
            self.rules.push(rule);
        } else {
            tracing::warn!(
                rule_id = %sanitize_alert_text(&rule.id),
                cap = MAX_ALERT_RULES,
                "alert rule cap reached; ignoring additional rule"
            );
        }
    }

    pub fn remove_rule(&mut self, id: &str) {
        self.rules.retain(|r| r.id != id);
        self.last_fired.remove(id);
        self.last_resolved.remove(id);
        self.subject_fired.retain(|(rule_id, _), _| rule_id != id);
        self.subject_open.retain(|(rule_id, _), _| rule_id != id);
    }

    pub fn set_authored_rules_policy(&mut self, policy: Arc<dyn Fn() -> bool + Send + Sync>) {
        self.authored_rules_policy = Some(policy);
    }

    fn authored_rules_allowed(&self) -> bool {
        self.authored_rules_policy
            .as_ref()
            .is_none_or(|policy| policy())
    }

    /// Unfiltered authoring snapshot. Only configuration mutation code should
    /// use this; UI and runtime decisions must use the entitled get_rules().
    pub fn stored_rules(&self) -> &[AlertRule] {
        &self.rules
    }

    pub fn get_rules(&self) -> &[AlertRule] {
        if self.authored_rules_allowed() {
            &self.rules
        } else {
            &self.baseline_rules
        }
    }

    /// Resolve effective delivery channels for `rule_id`, honoring owner
    /// Email/Webhook toggles on built-in rules even when authored rules are
    /// restricted by license tier.
    pub fn dispatch_channels(&self, rule_id: &str) -> Vec<AlertChannel> {
        Self::resolve_dispatch_channels(
            &self.rules,
            &self.baseline_rules,
            self.authored_rules_allowed(),
            rule_id,
        )
    }

    fn resolve_dispatch_channels(
        rules: &[AlertRule],
        baseline_rules: &[AlertRule],
        authored_allowed: bool,
        rule_id: &str,
    ) -> Vec<AlertChannel> {
        let active_rules = if authored_allowed {
            rules
        } else {
            baseline_rules
        };
        let mut channels = active_rules
            .iter()
            .find(|rule| rule.id == rule_id)
            .map(|rule| rule.channels.clone())
            .unwrap_or_default();
        if let Some(stored) = rules.iter().find(|rule| rule.id == rule_id) {
            for channel in [AlertChannel::Email, AlertChannel::Webhook] {
                if stored.channels.contains(&channel) && !channels.contains(&channel) {
                    channels.push(channel);
                }
            }
        }
        channels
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
        if !metric_value.is_finite() {
            return None;
        }
        let sanitized_detail = detail.map(sanitize_alert_text);
        let detail = sanitized_detail.as_deref();
        let authored_allowed = self.authored_rules_allowed();
        let active_len = if authored_allowed {
            self.rules.len()
        } else {
            self.baseline_rules.len()
        };
        for idx in 0..active_len {
            let rule = if authored_allowed {
                self.rules[idx].clone()
            } else {
                self.baseline_rules[idx].clone()
            };
            if rule_id.is_some_and(|id| id != rule.id) || !rule.enabled {
                continue;
            }
            if &rule.metric_type != metric_type || !rule.threshold.is_finite() {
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

            let in_cooldown = self
                .last_fired
                .get(&rule.id)
                .is_some_and(|last| is_in_cooldown(now_unix, *last, rule.cooldown_seconds));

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

                let channels = Self::resolve_dispatch_channels(
                    &self.rules,
                    &self.baseline_rules,
                    authored_allowed,
                    &rule.id,
                );
                self.history.push_back(event.clone());
                self.prune_history();
                self.push_pending_dispatch(event.clone(), channels);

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
                        // Row 12: a kill-switch resolve names the source that
                        // went off. The health metrics pass no detail when
                        // they resolve, so their text is unchanged.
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

                let channels = Self::resolve_dispatch_channels(
                    &self.rules,
                    &self.baseline_rules,
                    authored_allowed,
                    &rule.id,
                );
                self.history.push_back(event.clone());
                self.prune_history();
                self.push_pending_dispatch(event.clone(), channels);

                return Some(event);
            }
        }

        None
    }

    pub fn dropped_dispatch_count(&self) -> u64 {
        self.dropped_dispatch_count
    }

    fn alert_dispatch_priority(event: &AlertEvent) -> u8 {
        if event.status == AlertStatus::Resolved {
            return 0;
        }
        match event.metric_type {
            AlertMetricType::KillSwitchActivated | AlertMetricType::CircuitBreakerTripped => 3,
            AlertMetricType::BlockRate
            | AlertMetricType::ErrorRate
            | AlertMetricType::JudgeUnavailable
            | AlertMetricType::ProviderUnhealthy
            | AlertMetricType::JudgeProviderUnavailable
            | AlertMetricType::UptimeEndpointDown => 2,
            _ => 1,
        }
    }

    fn push_pending_dispatch(&mut self, event: AlertEvent, channels: Vec<AlertChannel>) {
        if self.pending_dispatch.len() >= MAX_PENDING_DISPATCH {
            let incoming_priority = Self::alert_dispatch_priority(&event);
            let evict_idx = self
                .pending_dispatch
                .iter()
                .enumerate()
                .min_by_key(|(_, (queued, _))| Self::alert_dispatch_priority(queued))
                .map(|(idx, (queued, _))| (idx, Self::alert_dispatch_priority(queued)));
            match evict_idx {
                Some((idx, lowest_priority)) if lowest_priority <= incoming_priority => {
                    if let Some((dropped, _)) = self.pending_dispatch.remove(idx) {
                        self.dropped_dispatch_count = self.dropped_dispatch_count.saturating_add(1);
                        tracing::warn!(
                            dropped_rule_id = %dropped.rule_id,
                            dropped_metric_type = ?dropped.metric_type,
                            dropped_status = ?dropped.status,
                            dropped_total = self.dropped_dispatch_count,
                            "alert dispatch queue full; dropped lowest-priority pending alert"
                        );
                    }
                }
                _ => {
                    self.dropped_dispatch_count = self.dropped_dispatch_count.saturating_add(1);
                    tracing::warn!(
                        dropped_rule_id = %event.rule_id,
                        dropped_metric_type = ?event.metric_type,
                        dropped_status = ?event.status,
                        dropped_total = self.dropped_dispatch_count,
                        "alert dispatch queue full; dropped lower-priority incoming alert"
                    );
                    return;
                }
            }
        }
        self.pending_dispatch.push_back((event, channels));
    }

    /// Record an event into history and enqueue it for notification dispatch on
    /// the supplied channels.
    pub fn enqueue_event_with_channels(&mut self, event: AlertEvent, channels: Vec<AlertChannel>) {
        if channels.contains(&AlertChannel::Log) {
            tracing::warn!(
                "ALERT {}: rule={}, subject={:?}, detail={}",
                if event.status == AlertStatus::Resolved {
                    "RESOLVED"
                } else {
                    "FIRING"
                },
                event.rule_name,
                event.subject,
                event.message
            );
        }
        self.record_event(event.clone());
        self.push_pending_dispatch(event, channels);
    }

    pub fn prune_history(&mut self) {
        while self.history.len() > self.max_history {
            self.history.pop_front();
        }
    }

    pub fn record_event(&mut self, mut event: AlertEvent) {
        event.rule_name = sanitize_alert_text(&event.rule_name);
        event.message = sanitize_alert_text(&event.message);
        event.subject = event.subject.as_deref().map(sanitize_alert_text);
        self.history.push_back(event);
        self.prune_history();
    }

    /// Report one subject's current state: a cron job or an uptime endpoint,
    /// on every monitor cycle. For each enabled rule of `metric_type`:
    /// - while its condition holds for `metric_value`, the subject alerts once
    ///   on entering `state` (if the rule's cooldown has passed since its last
    ///   alert, so a flapping subject does not page every cycle), and again at
    ///   once when `state` changes while it alerts (delayed, then missed);
    /// - repeats of the same state send nothing;
    /// - once the condition no longer holds, it sends one Resolved event.
    ///
    /// `message` describes the reported state, recovery included. Events carry
    /// the rule and the subject, go to history and wait in the delivery queue
    /// (`take_pending_dispatch`). A switched-off rule sends nothing, resolve
    /// included, and forgets the subjects it was alerting for.
    pub fn report_subject_state(
        &mut self,
        metric_type: &AlertMetricType,
        subject: &str,
        state: &str,
        metric_value: f64,
        message: &str,
        now_unix: i64,
    ) -> Vec<AlertEvent> {
        if !metric_value.is_finite() {
            return Vec::new();
        }
        let subject = sanitize_alert_text(subject);
        let subject = subject.as_str();
        let message = sanitize_alert_text(message);
        let message = message.as_str();
        let rule_ids: std::collections::HashSet<String> = self
            .get_rules()
            .iter()
            .map(|rule| rule.id.clone())
            .collect();
        self.subject_open
            .retain(|(rule_id, _), _| rule_ids.contains(rule_id));
        let rules: Vec<AlertRule> = self
            .get_rules()
            .iter()
            .filter(|rule| &rule.metric_type == metric_type)
            .cloned()
            .collect();
        let mut events = Vec::new();
        for rule in rules {
            let key = (rule.id.clone(), subject.to_owned());
            if !rule.enabled {
                self.subject_open.remove(&key);
                continue;
            }
            if !rule.threshold.is_finite() {
                continue;
            }
            let holds = rule.comparison.evaluate(metric_value, rule.threshold);
            let cooling = self
                .subject_fired
                .get(&key)
                .is_some_and(|last| is_in_cooldown(now_unix, *last, rule.cooldown_seconds));
            let status = match (holds, self.subject_open.get(&key)) {
                (true, Some(open)) if open == state => continue,
                (true, Some(open)) => {
                    let allow_immediate_escalation = rule.metric_type
                        == AlertMetricType::CronJobAlert
                        && open == "delayed"
                        && state == "missed";
                    if cooling && !allow_immediate_escalation {
                        continue;
                    }
                    AlertStatus::Firing
                }
                (true, None) => {
                    if cooling {
                        continue;
                    }
                    AlertStatus::Firing
                }
                (false, Some(_)) => AlertStatus::Resolved,
                (false, None) => continue,
            };
            let resolved = status == AlertStatus::Resolved;
            if resolved {
                self.subject_open.remove(&key);
            } else {
                self.subject_open.insert(key.clone(), state.to_owned());
                self.subject_fired.insert(key, now_unix);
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
                resolved_at: resolved.then_some(now_unix),
                status,
                message: message.to_owned(),
                subject: Some(subject.to_owned()),
            };
            if rule.channels.contains(&AlertChannel::Log) {
                tracing::warn!(
                    "ALERT {}: rule={}, subject={}, detail={}",
                    if resolved { "RESOLVED" } else { "FIRING" },
                    rule.name,
                    subject,
                    message
                );
            }
            let channels = self.dispatch_channels(&rule.id);
            self.history.push_back(event.clone());
            self.prune_history();
            self.push_pending_dispatch(event.clone(), channels);
            events.push(event);
        }
        // Size retain window from the largest active rule cooldown (at least 24h)
        // so rules with cooldowns > 86_400s keep cooldown memory intact.
        let retain_window = self
            .get_rules()
            .iter()
            .map(|rule| i128::from(rule.cooldown_seconds))
            .max()
            .unwrap_or(0)
            .max(86_400);
        self.subject_fired
            .retain(|_, last| i128::from(now_unix) - i128::from(*last) < retain_window);
        events
    }

    /// Remove open/cooldown subject tracking for deleted subjects (for example
    /// removed uptime endpoints) on rules of `metric_type`.
    pub fn prune_open_subjects_not_in(
        &mut self,
        metric_type: &AlertMetricType,
        active_subjects: &std::collections::HashSet<String>,
    ) {
        let matching_rule_ids: std::collections::HashSet<String> = self
            .rules
            .iter()
            .chain(self.baseline_rules.iter())
            .filter(|rule| &rule.metric_type == metric_type)
            .map(|rule| rule.id.clone())
            .collect();
        self.subject_open.retain(|(rule_id, subject), _| {
            !matching_rule_ids.contains(rule_id) || active_subjects.contains(subject)
        });
        self.subject_fired.retain(|(rule_id, subject), _| {
            !matching_rule_ids.contains(rule_id) || active_subjects.contains(subject)
        });
    }

    /// Subject and rule events recorded since the last call, for delivery.
    pub fn take_pending_dispatch(&mut self) -> Vec<AlertEvent> {
        self.pending_dispatch
            .drain(..)
            .map(|(event, _)| event)
            .collect()
    }

    /// Subject and rule events with their atomically captured rule channels.
    pub fn take_pending_dispatch_with_channels(&mut self) -> Vec<(AlertEvent, Vec<AlertChannel>)> {
        self.pending_dispatch.drain(..).collect()
    }

    pub fn export_checkpoint(&self) -> AlertStoreCheckpoint {
        AlertStoreCheckpoint {
            history: self.history.iter().cloned().collect(),
            last_fired: self.last_fired.clone(),
            last_resolved: self.last_resolved.clone(),
            subject_fired: self
                .subject_fired
                .iter()
                .map(|((rule_id, subject), ts)| (rule_id.clone(), subject.clone(), *ts))
                .collect(),
            subject_open: self
                .subject_open
                .iter()
                .map(|((rule_id, subject), state)| {
                    (rule_id.clone(), subject.clone(), state.clone())
                })
                .collect(),
        }
    }

    pub fn restore_checkpoint(&mut self, checkpoint: AlertStoreCheckpoint) {
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        self.restore_checkpoint_at(checkpoint, now_unix);
    }

    pub fn restore_checkpoint_at(&mut self, checkpoint: AlertStoreCheckpoint, now_unix: i64) {
        self.history = checkpoint.history.into_iter().collect();
        self.prune_history();
        // Drop future-dated cooldown timestamps and bound cardinality (R51-A3)
        // so a forged or clock-skewed checkpoint cannot suppress alerts or exhaust memory.
        self.last_fired = checkpoint
            .last_fired
            .into_iter()
            .filter(|(_, ts)| *ts <= now_unix)
            .take(MAX_ALERT_MAP_ENTRIES)
            .collect();
        self.last_resolved = checkpoint
            .last_resolved
            .into_iter()
            .filter(|(_, ts)| *ts <= now_unix)
            .take(MAX_ALERT_MAP_ENTRIES)
            .collect();
        self.subject_fired = checkpoint
            .subject_fired
            .into_iter()
            .filter(|(_, _, ts)| *ts <= now_unix)
            .take(MAX_ALERT_MAP_ENTRIES)
            .map(|(rule_id, subject, ts)| {
                (
                    (sanitize_alert_text(&rule_id), sanitize_alert_text(&subject)),
                    ts,
                )
            })
            .collect();
        self.subject_open = checkpoint
            .subject_open
            .into_iter()
            .take(MAX_ALERT_MAP_ENTRIES)
            .map(|(rule_id, subject, state)| {
                (
                    (sanitize_alert_text(&rule_id), sanitize_alert_text(&subject)),
                    sanitize_alert_text(&state),
                )
            })
            .collect();
    }

    pub fn get_owned_history(&self) -> Vec<AlertEvent> {
        self.history.iter().cloned().collect()
    }

    pub fn update_rule(&mut self, id: &str, rule: AlertRule) -> Result<(), String> {
        if let Some(existing) = self.rules.iter_mut().find(|r| r.id == id) {
            *existing = rule;
            Ok(())
        } else {
            Err(format!("rule {id} not found"))
        }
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
mod tests {
    use super::*;

    #[test]
    fn resolution_messages_follow_comparison_and_equality_boundaries() {
        for (comparison, firing, resolved, relation) in [
            (ComparisonOperator::GreaterThan, 2.0, 1.0, "above"),
            (ComparisonOperator::GreaterOrEqual, 1.0, 0.0, "at or above"),
            (ComparisonOperator::LessThan, 0.0, 1.0, "below"),
            (ComparisonOperator::LessOrEqual, 1.0, 2.0, "at or below"),
        ] {
            let mut store = AlertStore::new();
            store.add_rule(AlertRule {
                id: "comparison-copy".into(),
                name: "Boundary alert".into(),
                description: None,
                enabled: true,
                metric_type: AlertMetricType::TotalCalls,
                comparison,
                threshold: 1.0,
                evaluation_window_seconds: 60,
                cooldown_seconds: 0,
                channels: vec![AlertChannel::History],
            });
            let fired = store
                .evaluate_rule_metric(
                    "comparison-copy",
                    &AlertMetricType::TotalCalls,
                    firing,
                    1000,
                )
                .unwrap();
            assert_eq!(fired.status, AlertStatus::Firing);
            let event = store
                .evaluate_rule_metric(
                    "comparison-copy",
                    &AlertMetricType::TotalCalls,
                    resolved,
                    1001,
                )
                .unwrap();
            assert_eq!(event.status, AlertStatus::Resolved);
            assert_eq!(
                event.message,
                format!(
                    "Boundary alert resolved: value {resolved:.2} is no longer {relation} threshold 1.00"
                )
            );
            assert_eq!(event.comparison, format!("{comparison:?}"));
            assert_eq!(event.resolved_at, Some(1001));
            assert!(
                store
                    .evaluate_rule_metric(
                        "comparison-copy",
                        &AlertMetricType::TotalCalls,
                        resolved,
                        1002
                    )
                    .is_none()
            );
        }
    }

    #[test]
    fn alert_messages_preserve_values_near_precise_thresholds() {
        let mut store = AlertStore::new();
        store.add_rule(AlertRule {
            id: "precise-threshold".into(),
            name: "Precise alert".into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::BlockRate,
            comparison: ComparisonOperator::LessThan,
            threshold: 0.125,
            evaluation_window_seconds: 60,
            cooldown_seconds: 0,
            channels: vec![AlertChannel::History],
        });
        let firing = store
            .evaluate_rule_metric(
                "precise-threshold",
                &AlertMetricType::BlockRate,
                0.124,
                1000,
            )
            .unwrap();
        assert_eq!(firing.message, "Precise alert < 0.124 (threshold: 0.125)");
        let resolved = store
            .evaluate_rule_metric(
                "precise-threshold",
                &AlertMetricType::BlockRate,
                0.125,
                1001,
            )
            .unwrap();
        assert_eq!(
            resolved.message,
            "Precise alert resolved: value 0.125 is no longer below threshold 0.125"
        );
    }

    #[test]
    fn zero_cooldown_can_resolve_each_episode_in_the_same_second() {
        let mut store = AlertStore::new();
        store.add_rule(AlertRule {
            id: "same-second".into(),
            name: "Same-second episodes".into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::TotalCalls,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 0,
            channels: vec![AlertChannel::History],
        });
        for (value, status) in [
            (1.0, AlertStatus::Firing),
            (0.0, AlertStatus::Resolved),
            (1.0, AlertStatus::Firing),
            (0.0, AlertStatus::Resolved),
        ] {
            let event = store
                .evaluate_rule_metric("same-second", &AlertMetricType::TotalCalls, value, 1000)
                .unwrap();
            assert_eq!(event.status, status);
        }
        assert!(
            store
                .evaluate_rule_metric("same-second", &AlertMetricType::TotalCalls, 0.0, 1000)
                .is_none()
        );
        assert_eq!(store.get_history().len(), 4);
    }

    #[test]
    fn test_alert_store_new_has_default_rules() {
        let store = AlertStore::new();
        // Seven original built-ins, two Uptime rules (2026-10-18), and High Ask Rate.
        assert_eq!(store.rules.len(), 10);
        for rule in &store.rules {
            assert!(rule.enabled);
        }
    }

    #[test]
    fn default_high_ask_rate_rule_matches_spec() {
        let rules = default_alert_rules();
        let block_idx = rules
            .iter()
            .position(|r| r.id == DEFAULT_HIGH_BLOCK_RATE_ID)
            .expect("High Block Rate default rule present");
        let ask_idx = rules
            .iter()
            .position(|r| r.id == DEFAULT_HIGH_ASK_RATE_ID)
            .expect("High Ask Rate default rule present");
        assert_eq!(
            ask_idx,
            block_idx + 1,
            "High Ask Rate should sit right alongside High Block Rate"
        );
        let rule = &rules[ask_idx];
        assert_eq!(rule.id, "default_high_ask_rate");
        assert_eq!(rule.name, "High Ask Rate");
        assert_eq!(
            rule.description.as_deref(),
            Some("Ask rate exceeds 50% over the evaluation window")
        );
        assert!(rule.enabled);
        assert_eq!(rule.metric_type, AlertMetricType::AskRate);
        assert_eq!(rule.comparison, ComparisonOperator::GreaterThan);
        assert_eq!(rule.threshold, 0.50);
        assert_eq!(rule.evaluation_window_seconds, 300);
        assert_eq!(rule.cooldown_seconds, 300);
        assert_eq!(
            rule.channels,
            vec![AlertChannel::History, AlertChannel::Log]
        );
    }

    #[test]
    fn ask_rate_fires_above_threshold_respects_cooldown_and_resolves() {
        let mut store = AlertStore::new();
        // At or below 50% must not fire.
        assert!(
            store
                .evaluate_metric(&AlertMetricType::AskRate, 0.0, 1000)
                .is_none()
        );
        assert!(
            store
                .evaluate_metric(&AlertMetricType::AskRate, 0.50, 1005)
                .is_none()
        );

        // Above 50% fires default_high_ask_rate.
        let firing = store
            .evaluate_metric(&AlertMetricType::AskRate, 0.51, 1010)
            .expect("ask rate > 0.50 should fire");
        assert_eq!(firing.rule_id, DEFAULT_HIGH_ASK_RATE_ID);
        assert_eq!(firing.rule_name, "High Ask Rate");
        assert_eq!(firing.metric_type, AlertMetricType::AskRate);
        assert_eq!(firing.status, AlertStatus::Firing);
        assert!(firing.message.contains("0.51"));

        // Inside 300s cooldown: suppressed.
        assert!(
            store
                .evaluate_metric(&AlertMetricType::AskRate, 0.80, 1200)
                .is_none()
        );

        // After 300s cooldown: fires again if still above threshold.
        let refired = store
            .evaluate_metric(&AlertMetricType::AskRate, 0.80, 1310)
            .expect("ask rate still high after cooldown should fire");
        assert_eq!(refired.status, AlertStatus::Firing);

        // Drops back to <= 0.50: resolves once.
        let resolved = store
            .evaluate_metric(&AlertMetricType::AskRate, 0.50, 1400)
            .expect("ask rate dropping to 0.50 should resolve");
        assert_eq!(resolved.rule_id, DEFAULT_HIGH_ASK_RATE_ID);
        assert_eq!(resolved.status, AlertStatus::Resolved);
        assert_eq!(resolved.resolved_at, Some(1400));

        // Staying <= 0.50 does not emit duplicate resolutions.
        assert!(
            store
                .evaluate_metric(&AlertMetricType::AskRate, 0.25, 1450)
                .is_none()
        );
    }

    #[test]
    fn ask_rate_metric_type_round_trips_json() {
        let json = serde_json::to_string(&AlertMetricType::AskRate).expect("serialize AskRate");
        assert_eq!(json, "\"AskRate\"");
        let parsed: AlertMetricType = serde_json::from_str(&json).expect("deserialize AskRate");
        assert_eq!(parsed, AlertMetricType::AskRate);
    }

    #[test]
    fn seeded_ask_rate_threshold_cooldown_and_resolution_invariants() {
        // Deterministic splitmix64 PRNG sweeping ask-rate trajectories to pin
        // strict threshold, cooldown, and single-resolution invariants.
        for seed in 1u64..=128 {
            let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut next_u64 = || {
                state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
                let mut z = state;
                z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                z ^ (z >> 31)
            };

            let mut store = AlertStore::new();
            let mut now = 10_000i64;
            let mut last_fired: Option<i64> = None;
            let mut is_open = false;

            for step in 0..40 {
                let dt = (next_u64() % 400) as i64;
                now += dt;
                // Sample across [0.00, 1.00] in 1% steps including exact 0.50 boundary.
                let pct = (next_u64() % 101) as f64;
                let value = pct / 100.0;
                let event = store.evaluate_rule_metric(
                    DEFAULT_HIGH_ASK_RATE_ID,
                    &AlertMetricType::AskRate,
                    value,
                    now,
                );
                let active = value > 0.50;
                let in_cooldown = last_fired.is_some_and(|t| now - t < 300);

                if active {
                    if in_cooldown {
                        assert!(
                            event.is_none(),
                            "seed={seed} step={step} value={value} now={now} last_fired={last_fired:?}: must suppress during cooldown"
                        );
                    } else {
                        let ev = event.unwrap_or_else(|| {
                            panic!(
                                "seed={seed} step={step} value={value} now={now} last_fired={last_fired:?}: expected Firing"
                            )
                        });
                        assert_eq!(ev.status, AlertStatus::Firing, "seed={seed} step={step}");
                        assert_eq!(ev.rule_id, DEFAULT_HIGH_ASK_RATE_ID);
                        last_fired = Some(now);
                        is_open = true;
                    }
                } else if is_open {
                    let ev = event.unwrap_or_else(|| {
                        panic!("seed={seed} step={step} value={value} now={now}: expected Resolved")
                    });
                    assert_eq!(ev.status, AlertStatus::Resolved, "seed={seed} step={step}");
                    assert_eq!(ev.resolved_at, Some(now));
                    is_open = false;
                } else {
                    assert!(
                        event.is_none(),
                        "seed={seed} step={step} value={value} now={now}: must not emit when inactive and not open"
                    );
                }
            }
        }
    }

    #[test]
    fn test_default_rules_have_internal_channels() {
        let store = AlertStore::new();
        for rule in &store.rules {
            assert!(
                rule.channels.contains(&AlertChannel::History),
                "rule {} missing History channel",
                rule.name
            );
            assert!(
                rule.channels.contains(&AlertChannel::Log),
                "rule {} missing Log channel",
                rule.name
            );
        }
    }

    #[test]
    fn test_alert_store_add_remove_rule() {
        let mut store = AlertStore::new();
        let initial_count = store.rules.len();

        let rule = AlertRule {
            id: "test_rule_1".to_string(),
            name: "Test Rule".to_string(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::TotalCalls,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 100.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 60,
            channels: vec![AlertChannel::History],
        };
        store.add_rule(rule);
        assert_eq!(store.rules.len(), initial_count + 1);

        store.remove_rule("test_rule_1");
        assert_eq!(store.rules.len(), initial_count);
    }

    #[test]
    fn test_block_rate_exceeds_threshold_fires() {
        let mut store = AlertStore::new();
        let event = store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1000);
        assert!(event.is_some());
        let event = event.unwrap();
        assert_eq!(event.status, AlertStatus::Firing);
        assert!(event.message.contains("0.80"));
    }

    #[test]
    fn test_cooldown_suppresses_duplicates() {
        let mut store = AlertStore::new();

        let event = store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1000);
        assert!(event.is_some());

        let suppressed = store.evaluate_metric(&AlertMetricType::BlockRate, 0.9, 1100);
        assert!(suppressed.is_none());

        let after_cooldown = store.evaluate_metric(&AlertMetricType::BlockRate, 0.9, 1500);
        assert!(after_cooldown.is_some());
        let event = after_cooldown.unwrap();
        assert_eq!(event.status, AlertStatus::Firing);
    }

    #[test]
    fn test_same_metric_rule_in_cooldown_does_not_skip_later_rule() {
        let mut store = AlertStore::with_capacity(10);
        store.rules.clear();
        store.add_rule(AlertRule {
            id: "cooldown_rule".to_string(),
            name: "Cooldown Rule".to_string(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::BlockRate,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.20,
            evaluation_window_seconds: 60,
            cooldown_seconds: 300,
            channels: vec![AlertChannel::History],
        });
        store.add_rule(AlertRule {
            id: "later_rule".to_string(),
            name: "Later Rule".to_string(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::BlockRate,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.70,
            evaluation_window_seconds: 60,
            cooldown_seconds: 300,
            channels: vec![AlertChannel::History],
        });

        let first = store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1000);
        assert_eq!(first.unwrap().rule_id, "cooldown_rule");

        let second = store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1100);
        assert_eq!(second.unwrap().rule_id, "later_rule");
    }

    #[test]
    fn test_resolution_after_value_drops() {
        let mut store = AlertStore::new();

        let firing = store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1000);
        assert!(firing.is_some());

        let resolved = store.evaluate_metric(&AlertMetricType::BlockRate, 0.3, 2000);
        assert!(resolved.is_some());
        let event = resolved.unwrap();
        assert_eq!(event.status, AlertStatus::Resolved);
        assert!(event.resolved_at.is_some());
    }

    #[test]
    fn test_disabled_rule_never_fires() {
        let mut store = AlertStore::new();
        if let Some(rule) = store
            .rules
            .iter_mut()
            .find(|r| r.id == "default_high_block_rate")
        {
            rule.enabled = false;
        }

        let event = store.evaluate_metric(&AlertMetricType::BlockRate, 0.9, 1000);
        assert!(event.is_none());
    }

    #[test]
    fn test_kill_switch_activated_triggers_on_non_zero() {
        let mut store = AlertStore::new();
        let event = store.evaluate_metric(&AlertMetricType::KillSwitchActivated, 1.0, 1000);
        assert!(event.is_some());
        let event = event.unwrap();
        assert_eq!(event.status, AlertStatus::Firing);
    }

    #[test]
    fn test_total_calls_threshold() {
        let mut store = AlertStore::new();
        store.add_rule(AlertRule {
            id: "test_total_calls".to_string(),
            name: "High Total Calls".to_string(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::TotalCalls,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 100.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 60,
            channels: vec![AlertChannel::History],
        });

        let firing = store.evaluate_metric(&AlertMetricType::TotalCalls, 150.0, 1000);
        assert!(firing.is_some());
        assert_eq!(firing.unwrap().status, AlertStatus::Firing);

        let resolved = store.evaluate_metric(&AlertMetricType::TotalCalls, 50.0, 2000);
        assert!(resolved.is_some());
        assert_eq!(resolved.unwrap().status, AlertStatus::Resolved);
    }

    #[test]
    fn test_history_pruning() {
        let mut store = AlertStore::with_capacity(10);

        for i in 0..15 {
            store.history.push_back(AlertEvent {
                id: format!("event_{}", i),
                rule_id: "test".to_string(),
                rule_name: "Test".to_string(),
                metric_type: AlertMetricType::BlockRate,
                metric_value: 0.8,
                threshold: 0.5,
                comparison: "GreaterThan".to_string(),
                triggered_at: 1000 + i,
                resolved_at: None,
                status: AlertStatus::Firing,
                message: "test".to_string(),
                subject: None,
            });
        }

        store.prune_history();
        assert!(store.history.len() <= 10);
    }

    #[test]
    fn test_comparison_operators() {
        assert!(ComparisonOperator::GreaterThan.evaluate(1.0, 0.5));
        assert!(!ComparisonOperator::GreaterThan.evaluate(0.5, 1.0));

        assert!(ComparisonOperator::LessThan.evaluate(0.5, 1.0));
        assert!(!ComparisonOperator::LessThan.evaluate(1.0, 0.5));

        assert!(ComparisonOperator::GreaterOrEqual.evaluate(1.0, 1.0));
        assert!(ComparisonOperator::GreaterOrEqual.evaluate(1.5, 1.0));
        assert!(!ComparisonOperator::GreaterOrEqual.evaluate(0.5, 1.0));

        assert!(ComparisonOperator::LessOrEqual.evaluate(1.0, 1.0));
        assert!(ComparisonOperator::LessOrEqual.evaluate(0.5, 1.0));
        assert!(!ComparisonOperator::LessOrEqual.evaluate(1.5, 1.0));
    }

    #[test]
    fn test_empty_store_never_fires() {
        let mut store = AlertStore::with_capacity(10);
        store.rules.clear();

        let event = store.evaluate_metric(&AlertMetricType::BlockRate, 0.9, 1000);
        assert!(event.is_none());
    }

    #[test]
    fn test_get_history_returns_events() {
        let mut store = AlertStore::new();
        assert!(store.get_history().is_empty());

        store.evaluate_metric(&AlertMetricType::BlockRate, 0.8, 1000);
        assert_eq!(store.get_history().len(), 1);

        store.evaluate_metric(&AlertMetricType::ErrorRate, 0.5, 1000);
        assert_eq!(store.get_history().len(), 2);
    }

    #[test]
    fn evaluate_metric_with_detail_appends_to_message() {
        let mut store = AlertStore::new();
        let event = store
            .evaluate_metric_with_detail(
                &AlertMetricType::ProviderUnhealthy,
                1.0,
                1_000,
                Some("bailucode_x, ollama_slow"),
            )
            .expect("fires");
        assert!(
            event.message.contains("bailucode_x, ollama_slow"),
            "{}",
            event.message
        );
        assert!(event.message.contains("threshold: 0.00"));
    }

    #[test]
    fn legacy_judge_unavailable_metric_type_still_deserializes() {
        let json = r#""JudgeUnavailable""#;
        let parsed: AlertMetricType = serde_json::from_str(json).expect("legacy variant loads");
        assert_eq!(parsed, AlertMetricType::JudgeUnavailable);
        // New variants round-trip too.
        let new_json =
            serde_json::to_string(&AlertMetricType::JudgeProviderUnavailable).expect("serialize");
        assert_eq!(
            serde_json::from_str::<AlertMetricType>(&new_json).expect("round trip"),
            AlertMetricType::JudgeProviderUnavailable
        );
    }

    #[test]
    fn retired_judge_rule_id_is_replaced_by_scoped_defaults() {
        let rules = default_alert_rules();
        assert!(
            !rules
                .iter()
                .any(|rule| rule.id == RETIRED_JUDGE_UNAVAILABLE_ID),
            "retired judge-unavailable rule id must not be injected anymore"
        );
        let provider_unhealthy = rules
            .iter()
            .find(|rule| rule.id == DEFAULT_PROVIDER_UNHEALTHY_ID)
            .expect("Provider Unhealthy default rule present");
        assert_eq!(provider_unhealthy.name, "Provider Unhealthy");
        let judge_scoped = rules
            .iter()
            .find(|rule| rule.id == DEFAULT_JUDGE_PROVIDER_UNAVAILABLE_ID)
            .expect("Judge Provider Unavailable default rule present");
        assert_eq!(judge_scoped.name, "Judge Provider Unavailable");
        assert_eq!(
            judge_scoped.metric_type,
            AlertMetricType::JudgeProviderUnavailable
        );
        // Old configs that hydrated a store under the retired id are covered
        // by construction: AlertStore::new() seeds from default_alert_rules()
        // on every start (no persisted rules field), so the retired id can
        // never re-enter an active store.
        let fresh = crate::observability::AlertStore::default();
        assert!(
            fresh
                .rules()
                .iter()
                .all(|rule| rule.id != RETIRED_JUDGE_UNAVAILABLE_ID)
        );
    }

    #[test]
    fn subject_cooldown_blocks_flapping_state_changes() {
        let mut store = AlertStore::new();
        let now = 1_800_000_000;
        let first = store.report_subject_state(
            &AlertMetricType::UptimeEndpointDown,
            "api",
            "degraded",
            1.0,
            "404",
            now,
        );
        assert_eq!(first.len(), 1);
        // Alternating degraded <-> down inside the 600s cooldown is suppressed.
        assert!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "api",
                    "down",
                    1.0,
                    "500",
                    now + 30,
                )
                .is_empty()
        );
        // Once cooldown elapses, the new state can fire.
        let after = store.report_subject_state(
            &AlertMetricType::UptimeEndpointDown,
            "api",
            "down",
            1.0,
            "500",
            now + 600,
        );
        assert_eq!(after.len(), 1);
    }

    #[test]
    fn pending_dispatch_preserves_critical_alerts_and_counts_drops() {
        let mut store = AlertStore::new();
        let critical = AlertEvent {
            id: "crit-1".into(),
            rule_id: DEFAULT_KILL_SWITCH_ACTIVATED_ID.into(),
            rule_name: "Kill Switch".into(),
            metric_type: AlertMetricType::KillSwitchActivated,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 1_000,
            resolved_at: None,
            status: AlertStatus::Firing,
            message: "kill switch active".into(),
            subject: None,
        };
        store.enqueue_event_with_channels(critical, vec![AlertChannel::History]);
        for i in 0..(MAX_PENDING_DISPATCH + 10) {
            store.enqueue_event_with_channels(
                AlertEvent {
                    id: format!("res-{i}"),
                    rule_id: "noisy".into(),
                    rule_name: "Noisy".into(),
                    metric_type: AlertMetricType::TotalCalls,
                    metric_value: 0.0,
                    threshold: 1.0,
                    comparison: "GreaterThan".into(),
                    triggered_at: 1_001 + i as i64,
                    resolved_at: Some(1_001 + i as i64),
                    status: AlertStatus::Resolved,
                    message: "resolved".into(),
                    subject: None,
                },
                vec![AlertChannel::History],
            );
        }
        assert_eq!(store.dropped_dispatch_count(), 11);
        let drained = store.take_pending_dispatch();
        assert_eq!(drained.len(), MAX_PENDING_DISPATCH);
        assert!(
            drained.iter().any(|ev| ev.id == "crit-1"),
            "critical firing alert must survive lower-priority flood"
        );
    }

    #[test]
    fn restore_checkpoint_drops_future_dated_last_fired_and_subject_timestamps() {
        let mut store = AlertStore::new();
        let now = 1_700_000_000;
        let mut cp = AlertStoreCheckpoint::default();
        cp.last_fired
            .insert("high_block_rate".into(), now + 86_400 * 365);
        cp.last_fired.insert("high_error_rate".into(), now - 60);
        cp.last_resolved
            .insert("high_block_rate".into(), now + 3_600);
        cp.subject_fired
            .push(("cron_missed".into(), "job-a".into(), now + 99_999));
        cp.subject_fired
            .push(("cron_missed".into(), "job-b".into(), now - 10));

        store.restore_checkpoint_at(cp, now);
        assert!(!store.last_fired.contains_key("high_block_rate"));
        assert_eq!(store.last_fired.get("high_error_rate"), Some(&(now - 60)));
        assert!(!store.last_resolved.contains_key("high_block_rate"));
        assert!(
            !store
                .subject_fired
                .contains_key(&("cron_missed".into(), "job-a".into()))
        );
        assert_eq!(
            store
                .subject_fired
                .get(&("cron_missed".into(), "job-b".into())),
            Some(&(now - 10))
        );
    }

    #[test]
    fn r73_b1_b2_large_cooldown_never_wraps_and_extends_subject_retain_window() {
        let mut store = AlertStore::new();
        store.rules.clear();
        store.add_rule(AlertRule {
            id: "huge-cooldown".into(),
            name: "Huge Cooldown".into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::BlockRate,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.5,
            evaluation_window_seconds: 60,
            cooldown_seconds: 1u64 << 63,
            channels: vec![AlertChannel::History],
        });
        assert!(
            store
                .evaluate_rule_metric("huge-cooldown", &AlertMetricType::BlockRate, 0.9, 1_000)
                .is_some()
        );
        // Must remain suppressed instead of wrapping negative via `as i64`.
        assert!(
            store
                .evaluate_rule_metric("huge-cooldown", &AlertMetricType::BlockRate, 0.9, 2_000)
                .is_none()
        );

        store.add_rule(AlertRule {
            id: "long-subject-cooldown".into(),
            name: "Long Subject Cooldown".into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::UptimeEndpointDown,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 172_800,
            channels: vec![AlertChannel::History],
        });
        assert_eq!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "ep-1",
                    "down",
                    1.0,
                    "down",
                    1_000,
                )
                .len(),
            1
        );
        // Past 86_400s but inside 172_800s: cooldown memory must be retained.
        assert!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "ep-1",
                    "degraded",
                    1.0,
                    "degraded",
                    1_000 + 90_000,
                )
                .is_empty()
        );
        assert!(
            store
                .subject_fired
                .contains_key(&("long-subject-cooldown".into(), "ep-1".into()))
        );
        // Past 172_800s: state change may re-fire.
        assert_eq!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "ep-1",
                    "degraded",
                    1.0,
                    "degraded",
                    1_000 + 172_800,
                )
                .len(),
            1
        );
    }

    #[test]
    fn r73_b3_non_finite_values_and_thresholds_never_fire_or_resolve() {
        let mut store = AlertStore::new();
        assert!(
            store
                .evaluate_metric(&AlertMetricType::BlockRate, 0.9, 1_000)
                .is_some()
        );
        assert_eq!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "ep",
                    "down",
                    1.0,
                    "down",
                    1_000,
                )
                .len(),
            1
        );
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(
                store
                    .evaluate_metric(&AlertMetricType::BlockRate, bad, 1_001)
                    .is_none()
            );
            assert!(
                store
                    .report_subject_state(
                        &AlertMetricType::UptimeEndpointDown,
                        "ep",
                        "ok",
                        bad,
                        "bad",
                        1_001,
                    )
                    .is_empty()
            );
        }
        assert!(
            store
                .subject_open
                .contains_key(&(DEFAULT_UPTIME_ENDPOINT_DOWN_ID.into(), "ep".into()))
        );
        // A NaN threshold on an open rule must never resolve the open alert.
        if let Some(rule) = store
            .rules
            .iter_mut()
            .find(|r| r.id == DEFAULT_UPTIME_ENDPOINT_DOWN_ID)
        {
            rule.threshold = f64::NAN;
        }
        assert!(
            store
                .report_subject_state(
                    &AlertMetricType::UptimeEndpointDown,
                    "ep",
                    "ok",
                    0.0,
                    "nan-threshold",
                    1_002,
                )
                .is_empty()
        );
        assert!(
            store
                .subject_open
                .contains_key(&(DEFAULT_UPTIME_ENDPOINT_DOWN_ID.into(), "ep".into()))
        );
    }

    #[test]
    fn r73_b4_lifecycle_prunes_all_four_maps_and_caps_add_rule() {
        let mut store = AlertStore::new();
        let make = |id: &str| AlertRule {
            id: id.into(),
            name: id.into(),
            description: None,
            enabled: true,
            metric_type: AlertMetricType::UptimeEndpointDown,
            comparison: ComparisonOperator::GreaterThan,
            threshold: 0.0,
            evaluation_window_seconds: 60,
            cooldown_seconds: 300,
            channels: vec![AlertChannel::History],
        };
        store.add_rule(make("custom-rm"));
        store.add_rule(make("custom-rm"));
        assert_eq!(
            store.rules.iter().filter(|r| r.id == "custom-rm").count(),
            1,
            "add_rule must deduplicate by id"
        );
        store.last_fired.insert("custom-rm".into(), 100);
        store.last_resolved.insert("custom-rm".into(), 110);
        store
            .subject_fired
            .insert(("custom-rm".into(), "ep".into()), 100);
        store
            .subject_open
            .insert(("custom-rm".into(), "ep".into()), "down".into());
        store.remove_rule("custom-rm");
        assert!(!store.last_fired.contains_key("custom-rm"));
        assert!(!store.last_resolved.contains_key("custom-rm"));
        assert!(
            !store
                .subject_fired
                .contains_key(&("custom-rm".into(), "ep".into()))
        );
        assert!(
            !store
                .subject_open
                .contains_key(&("custom-rm".into(), "ep".into()))
        );

        store.add_rule(make("custom-cfg"));
        store.last_fired.insert("custom-cfg".into(), 100);
        store.last_resolved.insert("custom-cfg".into(), 110);
        store
            .subject_fired
            .insert(("custom-cfg".into(), "ep".into()), 100);
        store
            .subject_open
            .insert(("custom-cfg".into(), "ep".into()), "down".into());
        store.apply_config_rules(&[]);
        assert!(!store.last_fired.contains_key("custom-cfg"));
        assert!(!store.last_resolved.contains_key("custom-cfg"));
        assert!(
            !store
                .subject_fired
                .contains_key(&("custom-cfg".into(), "ep".into()))
        );
        assert!(
            !store
                .subject_open
                .contains_key(&("custom-cfg".into(), "ep".into()))
        );

        for i in 0..(MAX_ALERT_RULES + 20) {
            store.add_rule(make(&format!("rule-{i}")));
        }
        assert_eq!(store.rules.len(), MAX_ALERT_RULES);
    }
}
