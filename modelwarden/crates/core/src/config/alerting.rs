use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::observability::{AlertChannel, AlertRule};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AlertingConfig {
    #[serde(default = "super::defaults::default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub notification_channels: Vec<NotificationChannelConfig>,
    /// Authored rules and overrides of built-ins, persisted with the config.
    /// Missing rules retain the built-in defaults on existing installations.
    #[serde(default)]
    pub rules: Vec<AlertRule>,
}

impl Default for AlertingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            notification_channels: Vec::new(),
            rules: Vec::new(),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct NotificationChannelConfig {
    pub name: String,
    pub kind: AlertChannel,
    #[serde(default = "super::defaults::default_true")]
    pub enabled: bool,
    pub endpoint: String,
    #[serde(
        default,
        serialize_with = "super::serialization::serialize_hashmap_sorted"
    )]
    pub headers: HashMap<String, String>,
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    pub smtp_port: Option<u16>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: Option<String>,
    pub smtp_to: Option<Vec<String>>,
    #[serde(
        default,
        skip_serializing_if = "crate::notification_credentials::NotificationCredentialReferences::is_empty"
    )]
    pub credential_refs: crate::notification_credentials::NotificationCredentialReferences,
}

impl std::fmt::Debug for NotificationChannelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NotificationChannelConfig")
            .field("name", &self.name)
            .field("kind", &self.kind)
            .field("enabled", &self.enabled)
            .field("credentials", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

pub(crate) fn default_timeout_ms() -> u64 {
    5000
}

pub fn validate_alerting_config(channels: &[NotificationChannelConfig], errors: &mut Vec<String>) {
    let mut names = std::collections::HashSet::new();
    for (index, ch) in channels.iter().enumerate() {
        let prefix = format!("alerting.notification_channels[{index}]");
        if ch.validate_credential_references().is_err() {
            errors.push(format!("{prefix}.credential_refs must contain valid, nonconflicting sources for this channel type"));
        }
        if matches!(ch.kind, AlertChannel::Webhook) {
            let mut header_names = std::collections::HashSet::new();
            for (name, value) in &ch.headers {
                if reqwest::header::HeaderName::from_bytes(name.as_bytes()).is_err()
                    || reqwest::header::HeaderValue::from_str(value).is_err()
                    || !header_names.insert(name.to_ascii_lowercase())
                {
                    errors.push(format!(
                        "{prefix}.headers must contain valid, unique HTTP headers"
                    ));
                    break;
                }
            }
        }
        let name = ch.name.trim();
        if name.is_empty() {
            errors.push(format!("{prefix}.name must be set"));
        } else if !names.insert(name.to_ascii_lowercase()) {
            errors.push(format!("{prefix}.name '{name}' is duplicated"));
        }
        if ch.timeout_ms < 100 || ch.timeout_ms > 60000 {
            errors.push(format!("{prefix}.timeout_ms must be between 100 and 60000"));
        }
        match ch.kind {
            AlertChannel::Email => {
                if ch.enabled
                    && ch.endpoint.trim().is_empty()
                    && ch.credential_refs.endpoint.is_none()
                {
                    errors.push(format!(
                        "{prefix}.endpoint (SMTP host) must be set for Email channels"
                    ));
                }
                if let Some(port) = ch.smtp_port
                    && port == 0
                {
                    errors.push(format!("{prefix}.smtp_port must be between 1 and 65535"));
                }
            }
            AlertChannel::Webhook => {
                let ep = ch.endpoint.trim();
                if ch.credential_refs.endpoint.is_some() {
                    // The resolved destination is validated during preparation.
                } else if ep.is_empty() && ch.enabled {
                    errors.push(format!(
                        "{prefix}.endpoint must be set for {:?} channels",
                        ch.kind
                    ));
                } else if !ep.is_empty()
                    && (reqwest::Url::parse(ep).is_err()
                        || !(ep.starts_with("http://") || ep.starts_with("https://")))
                {
                    errors.push(format!(
                        "{prefix}.endpoint must be a valid http:// or https:// URL for {:?} channels",
                        ch.kind
                    ));
                }
            }
            AlertChannel::History | AlertChannel::Log => {
                // Internal channels don't need config validation
            }
        }
    }
}

/// Shared validation for file, full-config and scoped rule writes.
pub fn validate_alert_rules(rules: &[AlertRule], errors: &mut Vec<String>) {
    let defaults = crate::observability::default_alert_rules();
    for rule in rules {
        let Some(builtin) = defaults.iter().find(|builtin| builtin.id == rule.id) else {
            errors.push("alerting.rules may only set builtin Email/Webhook delivery".into());
            continue;
        };
        let mut shape = rule.clone();
        shape.channels = builtin.channels.clone();
        if &shape != builtin {
            errors.push(format!(
                "alerting.rules[{}] may only change Email/Webhook delivery",
                rule.id
            ));
        }
        if !rule.channels.contains(&AlertChannel::History)
            || !rule.channels.contains(&AlertChannel::Log)
        {
            errors.push("builtin alerts always deliver to History and Log".into());
        }
    }

    if rules.len() > 256 {
        errors.push("alerting.rules must contain at most 256 rules".into());
    }
    let mut ids = std::collections::HashSet::new();
    for (index, rule) in rules.iter().enumerate() {
        let prefix = format!("alerting.rules[{index}]");
        if rule.id.is_empty()
            || rule.id.len() > 128
            || !rule
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            errors.push(format!(
                "{prefix}.id must be 1-128 ASCII letters, digits, hyphens or underscores"
            ));
        }
        if !ids.insert(&rule.id) {
            errors.push(format!("{prefix}.id is duplicated"));
        }
        if rule.name.trim().is_empty() || rule.name.len() > 256 {
            errors.push(format!(
                "{prefix}.name must be 1-256 characters and non-empty"
            ));
        }
        if rule
            .description
            .as_ref()
            .is_some_and(|value| value.len() > 1024)
        {
            errors.push(format!(
                "{prefix}.description must be at most 1024 characters"
            ));
        }
        if !rule.threshold.is_finite() || rule.threshold < 0.0 {
            errors.push(format!(
                "{prefix}.threshold must be finite and non-negative"
            ));
        }
        let event_only = rule.evaluation_window_seconds == 0
            && matches!(
                rule.metric_type,
                crate::observability::AlertMetricType::KillSwitchActivated
                    | crate::observability::AlertMetricType::CircuitBreakerTripped
            );
        if (!event_only && rule.evaluation_window_seconds < 60)
            || rule.evaluation_window_seconds > i64::MAX as u64
        {
            errors.push(format!(
                "{prefix}.evaluation_window_seconds must be between 60 and {}",
                i64::MAX
            ));
        }
        if rule.cooldown_seconds > 86400 {
            errors.push(format!("{prefix}.cooldown_seconds must be at most 86400"));
        }
        if rule.channels.len() > 7 {
            errors.push(format!(
                "{prefix}.channels must contain at most seven channels"
            ));
        }
    }
}
