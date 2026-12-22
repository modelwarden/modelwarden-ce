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

/// Transport security mode for SMTP notification channels (Bug 8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmtpTlsMode {
    /// Opportunistic/required STARTTLS upgrade (typically port 587). Default.
    #[default]
    Starttls,
    /// Implicit TLS / SMTPS (typically port 465).
    #[serde(alias = "smtps")]
    Tls,
    /// Plaintext SMTP, allowed strictly for loopback hosts only.
    #[serde(alias = "plain", alias = "none")]
    LoopbackPlain,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub smtp_tls_mode: Option<SmtpTlsMode>,
    pub smtp_username: Option<String>,
    pub smtp_password: Option<String>,
    pub smtp_from: Option<String>,
    pub smtp_to: Option<Vec<String>>,
    pub routing_key: Option<String>,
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
        if matches!(
            ch.kind,
            AlertChannel::Webhook
                | AlertChannel::Slack
                | AlertChannel::Discord
                | AlertChannel::PagerDuty
        ) {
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
                let host = ch.endpoint.trim();
                if ch.enabled && host.is_empty() && ch.credential_refs.endpoint.is_none() {
                    errors.push(format!(
                        "{prefix}.endpoint (SMTP host) must be set for Email channels"
                    ));
                } else if !ch.endpoint.trim().is_empty()
                    && ch.credential_refs.endpoint.is_none()
                    && let Err(err) = crate::egress_policy::validate_host_syntax(ch.endpoint.trim())
                {
                    errors.push(format!("{prefix}.endpoint SMTP host is invalid: {err}"));
                }
                if !host.is_empty() && ch.credential_refs.endpoint.is_none() {
                    let zone = if ch.smtp_tls_mode == Some(SmtpTlsMode::LoopbackPlain) {
                        crate::egress::TrustZone::LocalLoopback
                    } else {
                        crate::egress::TrustZone::OperatorEndpoint
                    };
                    if let Err(err) = crate::egress::validate_domain_for_zone(host, zone) {
                        errors.push(format!("{prefix}.endpoint SMTP host is disallowed: {err}"));
                    }
                }
                if let Some(port) = ch.smtp_port
                    && port == 0
                {
                    errors.push(format!("{prefix}.smtp_port must be between 1 and 65535"));
                }
            }
            AlertChannel::Webhook | AlertChannel::Slack | AlertChannel::Discord => {
                let ep = ch.endpoint.trim();
                if ch.credential_refs.endpoint.is_some() {
                    // The resolved destination is validated during preparation.
                } else if ep.is_empty() && ch.enabled {
                    errors.push(format!(
                        "{prefix}.endpoint must be set for {:?} channels",
                        ch.kind
                    ));
                } else if !ep.is_empty() {
                    if let Err(err) = crate::egress_policy::validate_configured_http_url_syntax(ep)
                    {
                        errors.push(format!(
                            "{prefix}.endpoint must be a valid http:// or https:// URL for {:?} channels ({err})",
                            ch.kind
                        ));
                    } else if let Err(err) = crate::egress::validate_http_url(
                        ep,
                        crate::egress::TrustZone::OperatorEndpoint,
                        None,
                    ) {
                        errors.push(format!(
                            "{prefix}.endpoint is disallowed for {:?} channels: {err}",
                            ch.kind
                        ));
                    }
                }
            }
            AlertChannel::PagerDuty => {
                if ch.enabled
                    && ch.routing_key.as_ref().is_none_or(|k| k.trim().is_empty())
                    && ch.credential_refs.routing_key.is_none()
                {
                    errors.push(format!(
                        "{prefix}.routing_key must be set for PagerDuty channels"
                    ));
                }
                let ep = ch.endpoint.trim();
                if ch.credential_refs.endpoint.is_none() && !ep.is_empty() {
                    if let Err(err) = crate::egress_policy::validate_configured_http_url_syntax(ep)
                    {
                        errors.push(format!(
                            "{prefix}.endpoint must be a valid http:// or https:// URL for PagerDuty channels ({err})"
                        ));
                    } else if let Err(err) = crate::egress::validate_http_url(
                        ep,
                        crate::egress::TrustZone::OperatorEndpoint,
                        None,
                    ) {
                        errors.push(format!(
                            "{prefix}.endpoint is disallowed for PagerDuty channels: {err}"
                        ));
                    }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagerduty_endpoint_is_checked_against_egress_zone() {
        let mut errors = Vec::new();
        let ch = NotificationChannelConfig {
            name: "pd".into(),
            kind: AlertChannel::PagerDuty,
            enabled: true,
            endpoint: "http://169.254.169.254/latest/meta-data".into(),
            headers: HashMap::new(),
            timeout_ms: default_timeout_ms(),
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: Some("rk".into()),
            credential_refs: Default::default(),
        };
        validate_alerting_config(&[ch], &mut errors);
        assert!(
            errors.iter().any(|e| {
                e.contains("disallowed for PagerDuty")
                    || e.contains("blocked reserved, link-local, or metadata IP")
            }),
            "expected egress rejection for IMDS PagerDuty endpoint, got {errors:?}"
        );
    }
}
