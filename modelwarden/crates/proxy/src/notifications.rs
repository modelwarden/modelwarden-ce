use std::time::Duration;

use async_trait::async_trait;
use mw_core::config::NotificationChannelConfig;
use mw_core::egress_policy::EgressPolicy;
use mw_core::notifications::{NotificationDispatcher, NotificationError, NotificationSender};
use mw_core::observability::{AlertChannel, AlertEvent, AlertMetricType};
use mw_core::redaction::redact_egress_text;
/// Safe, credential-free classification from the notification runtime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationTestSendError {
    Configuration,
    Http,
    Smtp,
    Timeout,
    Internal,
    Serialize,
}

impl NotificationTestSendError {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Configuration => "notification configuration is invalid",
            Self::Http => "HTTP delivery failed",
            Self::Smtp => "SMTP delivery failed",
            Self::Timeout => "notification delivery timed out",
            Self::Internal => "notification runtime failed",
            Self::Serialize => "notification serialization failed",
        }
    }
}
use serde_json::json;

fn http_notification_error(error: reqwest::Error) -> NotificationError {
    if error.is_builder() {
        NotificationError::Config("invalid notification request settings".into())
    } else if error.is_timeout() {
        NotificationError::Timeout("notification request timed out".into())
    } else {
        NotificationError::Http("notification transport failed".into())
    }
}

fn require_prepared(config: &NotificationChannelConfig) -> Result<(), NotificationError> {
    if !config.credential_refs.is_empty() {
        return Err(NotificationError::Config(
            "notification credential sources were not prepared".into(),
        ));
    }
    Ok(())
}

fn redact_alert_event(event: &AlertEvent, redact_keys: &[String]) -> AlertEvent {
    let mut sanitized = event.clone();
    sanitized.rule_name = redact_egress_text(&event.rule_name, redact_keys);
    sanitized.message = redact_egress_text(&event.message, redact_keys);
    sanitized.subject = event
        .subject
        .as_deref()
        .map(|s| redact_egress_text(s, redact_keys));
    sanitized
}

type HttpClient = Result<reqwest::Client, reqwest::Error>;

fn http_client(timeout_ms: u64, policy: &EgressPolicy) -> HttpClient {
    let timeout = Duration::from_millis(timeout_ms.max(100));
    let connect_timeout = Duration::from_millis(timeout_ms.clamp(100, 10_000));
    policy.build_http_client(Some(timeout), Some(connect_timeout))
}

async fn send_http_json(
    client: &HttpClient,
    config: &NotificationChannelConfig,
    policy: &EgressPolicy,
    endpoint: &str,
    payload: &serde_json::Value,
    channel_label: &str,
    idempotency_key: Option<&str>,
) -> Result<(), NotificationError> {
    require_prepared(config)?;
    let url = reqwest::Url::parse(endpoint)
        .map_err(|_| NotificationError::Config("invalid notification endpoint URL".into()))?;
    let addrs = policy
        .resolve_http_url(&url, true)
        .await
        .map_err(|err| match err {
            mw_core::egress_policy::EgressPolicyError::DnsResolutionFailed(_) => {
                NotificationError::Http("notification destination lookup failed".into())
            }
            _ => NotificationError::Config("notification endpoint blocked by egress policy".into()),
        })?;
    let client = client
        .as_ref()
        .map_err(|_| NotificationError::Config("notification HTTP client is unavailable".into()))?;
    let mut headers = reqwest::header::HeaderMap::new();
    for (name, value) in &config.headers {
        let name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| NotificationError::Config("invalid notification header name".into()))?;
        let value = reqwest::header::HeaderValue::from_str(value)
            .map_err(|_| NotificationError::Config("invalid notification header value".into()))?;
        if headers.insert(name, value).is_some() {
            return Err(NotificationError::Config(
                "duplicate notification header name".into(),
            ));
        }
    }
    if let Some(key) = idempotency_key.map(str::trim).filter(|k| !k.is_empty()) {
        let header_name = reqwest::header::HeaderName::from_static("idempotency-key");
        if !headers.contains_key(&header_name)
            && let Ok(val) = reqwest::header::HeaderValue::from_str(key)
        {
            headers.insert(header_name, val);
        }
    }
    let host = url.host_str().unwrap_or_default().to_string();
    let response = policy
        .scope_pinned_dns(
            &host,
            addrs,
            client.post(url).headers(headers).json(payload).send(),
        )
        .await
        .map_err(http_notification_error)?;
    let status = response.status();
    if !status.is_success() {
        let msg = format!("{channel_label} returned {status}");
        // Do not retry non-retryable 4xx client errors (R16-B-1).
        if matches!(status.as_u16(), 400 | 401 | 403 | 404 | 422) {
            return Err(NotificationError::Config(msg));
        }
        return Err(NotificationError::Http(msg));
    }
    Ok(())
}

fn validate_smtp_relay(
    host: &str,
    tls_mode: mw_core::config::SmtpTlsMode,
) -> Result<(), NotificationError> {
    let cleaned = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        cleaned.as_str(),
        "metadata"
            | "metadata.goog"
            | "metadata.google.internal"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) {
        return Err(NotificationError::Config(
            "SMTP relay targets metadata host".into(),
        ));
    }
    tokio_rustls::rustls::pki_types::ServerName::try_from(host)
        .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))?;
    let zone = match tls_mode {
        mw_core::config::SmtpTlsMode::LoopbackPlain => mw_core::egress::TrustZone::LocalLoopback,
        mw_core::config::SmtpTlsMode::Starttls | mw_core::config::SmtpTlsMode::Tls => {
            mw_core::egress::TrustZone::OperatorEndpoint
        }
    };
    mw_core::egress::validate_domain_for_zone(host, zone)
        .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))?;
    Ok(())
}

fn resolve_smtp_tls_mode(
    config: &NotificationChannelConfig,
    port: u16,
) -> mw_core::config::SmtpTlsMode {
    config.smtp_tls_mode.unwrap_or(if port == 465 {
        mw_core::config::SmtpTlsMode::Tls
    } else {
        mw_core::config::SmtpTlsMode::Starttls
    })
}

pub struct EmailSender {
    config: NotificationChannelConfig,
    egress_policy: EgressPolicy,
    redact_keys: Vec<String>,
}

impl EmailSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self::with_policy(config, EgressPolicy::strict_public(), Vec::new())
    }

    pub fn with_policy(
        config: NotificationChannelConfig,
        egress_policy: EgressPolicy,
        redact_keys: Vec<String>,
    ) -> Self {
        Self {
            config,
            egress_policy,
            redact_keys,
        }
    }
}

#[async_trait]
impl NotificationSender for EmailSender {
    fn channel_kind(&self) -> AlertChannel {
        AlertChannel::Email
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError> {
        require_prepared(&self.config)?;
        use lettre::transport::smtp::SmtpTransport;
        use lettre::transport::smtp::client::{Tls, TlsParameters};
        use lettre::{Message, Transport, transport::smtp::authentication::Credentials};

        let event = redact_alert_event(event, &self.redact_keys);
        let host = self.config.endpoint.trim();
        let port = self
            .config
            .smtp_port
            .unwrap_or(match self.config.smtp_tls_mode {
                Some(mw_core::config::SmtpTlsMode::Tls) => 465,
                Some(mw_core::config::SmtpTlsMode::LoopbackPlain) => 25,
                _ => 587,
            });
        let tls_mode = resolve_smtp_tls_mode(&self.config, port);
        validate_smtp_relay(host, tls_mode)?;
        let username = self.config.smtp_username.as_deref().unwrap_or("");
        let password = self.config.smtp_password.as_deref().unwrap_or("");
        let from = self
            .config
            .smtp_from
            .as_deref()
            .unwrap_or("alerts@modelwarden.local");
        let recipients = self
            .config
            .smtp_to
            .clone()
            .unwrap_or_else(|| vec!["alerts@localhost".to_string()]);
        if recipients.is_empty() {
            return Err(NotificationError::Config(
                "SMTP recipient list is empty".into(),
            ));
        }

        let subject = email_subject(&event);
        let body = format!(
            "Alert: {}\nStatus: {:?}\nRule: {}\n{}Metric: {:?}\nValue: {:.2}\nThreshold: {:.2}\nTime: {}\n\nMessage: {}",
            event.rule_name,
            event.status,
            event.rule_id,
            event
                .subject
                .as_ref()
                .map(|subject| format!("Subject: {subject}\n"))
                .unwrap_or_default(),
            event.metric_type,
            event.metric_value,
            event.threshold,
            event.triggered_at,
            event.message,
        );

        let mut builder = Message::builder().from(
            from.parse()
                .map_err(|_| NotificationError::Config("invalid SMTP sender".into()))?,
        );
        for recipient in &recipients {
            builder = builder.to(recipient
                .parse()
                .map_err(|_| NotificationError::Config("invalid SMTP recipient".into()))?);
        }
        let email = builder
            .subject(subject)
            .body(body)
            .map_err(|_| NotificationError::Serialize("failed to build SMTP message".into()))?;

        // Enforce SSRF & DNS-rebinding policy before connecting to SMTP relay,
        // pinning validated IP addresses while preserving pure-rustls host SNI
        // and certificate hostname verification.
        let validated_addrs = self
            .egress_policy
            .resolve_socket_addrs(host, port)
            .await
            .map_err(|_| NotificationError::Config("SMTP relay blocked or unresolvable".into()))?;
        if tls_mode == mw_core::config::SmtpTlsMode::LoopbackPlain
            && validated_addrs
                .iter()
                .any(|addr| !mw_core::egress::is_loopback_ip(addr.ip()))
        {
            return Err(NotificationError::Config(
                "plaintext SMTP is allowed only for loopback relays".into(),
            ));
        }
        let tls = match tls_mode {
            mw_core::config::SmtpTlsMode::Starttls => {
                let params = TlsParameters::builder(host.to_string())
                    .build_rustls()
                    .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))?;
                Tls::Required(params)
            }
            mw_core::config::SmtpTlsMode::Tls => {
                let params = TlsParameters::builder(host.to_string())
                    .build_rustls()
                    .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))?;
                Tls::Wrapper(params)
            }
            mw_core::config::SmtpTlsMode::LoopbackPlain => Tls::None,
        };
        let has_creds = !username.is_empty() || !password.is_empty();
        let creds = Credentials::new(username.to_string(), password.to_string());
        let timeout = Duration::from_millis(self.config.timeout_ms);

        tokio::task::spawn_blocking(move || {
            let mut last_error = None;
            for addr in validated_addrs {
                let mut builder = SmtpTransport::builder_dangerous(addr.ip().to_string())
                    .port(addr.port())
                    .tls(tls.clone())
                    .timeout(Some(timeout));
                if has_creds {
                    builder = builder.credentials(creds.clone());
                }
                let mailer = builder.build();
                match mailer.send(&email) {
                    Ok(_) => return Ok(()),
                    Err(error) => {
                        let connect_failover_eligible = !error.is_tls()
                            && !error.is_response()
                            && !error.is_client()
                            && !error.is_permanent()
                            && !error.is_timeout();
                        if !connect_failover_eligible {
                            return Err(if error.is_timeout() {
                                NotificationError::Timeout("SMTP delivery timed out".into())
                            } else {
                                NotificationError::Smtp("SMTP transport failed".into())
                            });
                        }
                        last_error = Some(error);
                    }
                }
            }
            Err(match last_error {
                Some(error) if error.is_timeout() => {
                    NotificationError::Timeout("SMTP delivery timed out".into())
                }
                _ => NotificationError::Smtp("SMTP transport failed".into()),
            })
        })
        .await
        .map_err(|_| NotificationError::Internal("SMTP worker stopped".into()))?
    }
}

pub struct WebhookSender {
    config: NotificationChannelConfig,
    egress_policy: EgressPolicy,
    redact_keys: Vec<String>,
    client: HttpClient,
}

impl WebhookSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self::with_policy(config, EgressPolicy::strict_public(), Vec::new())
    }

    pub fn with_policy(
        config: NotificationChannelConfig,
        egress_policy: EgressPolicy,
        redact_keys: Vec<String>,
    ) -> Self {
        let client = http_client(config.timeout_ms, &egress_policy);
        Self {
            config,
            egress_policy,
            redact_keys,
            client,
        }
    }
}

#[async_trait]
impl NotificationSender for WebhookSender {
    fn channel_kind(&self) -> AlertChannel {
        AlertChannel::Webhook
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError> {
        require_prepared(&self.config)?;
        let event = redact_alert_event(event, &self.redact_keys);
        let payload = json!({
            "rule_id": event.rule_id,
            "rule_name": event.rule_name,
            "metric_type": format!("{:?}", event.metric_type),
            "metric_value": event.metric_value,
            "threshold": event.threshold,
            "status": format!("{:?}", event.status),
            "message": event.message,
            "triggered_at": event.triggered_at,
            "subject": event.subject,
        });

        send_http_json(
            &self.client,
            &self.config,
            &self.egress_policy,
            self.config.endpoint.trim(),
            &payload,
            "webhook",
            Some(&event.id),
        )
        .await
    }
}

pub struct SlackSender {
    config: NotificationChannelConfig,
    egress_policy: EgressPolicy,
    redact_keys: Vec<String>,
    client: HttpClient,
}

impl SlackSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self::with_policy(config, EgressPolicy::strict_public(), Vec::new())
    }

    pub fn with_policy(
        config: NotificationChannelConfig,
        egress_policy: EgressPolicy,
        redact_keys: Vec<String>,
    ) -> Self {
        let client = http_client(config.timeout_ms, &egress_policy);
        Self {
            config,
            egress_policy,
            redact_keys,
            client,
        }
    }
}

/// Neutralize Slack special broadcasts (`<!here>`, `<!channel>`, `<!everyone>`,
/// `<!subteam^...>`) and user/role mentions (`<@...>`) without losing
/// human-readable alert text.
fn neutralize_slack_mentions(input: &str) -> String {
    input
        .replace("<!", "<\u{200B}!")
        .replace("<@", "<\u{200B}@")
}

/// Neutralize Discord broadcast (`@everyone`, `@here`, case-insensitive) and
/// user/role mentions (`<@...>`, `<@!...>`, `<@&...>`) without losing
/// human-readable alert text.
fn neutralize_discord_mentions(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(pos) = rest.find('@') {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + 1..];
        let lower_after = after.to_ascii_lowercase();
        if pos > 0 && rest.as_bytes()[pos - 1] == b'<' {
            out.push('\u{200B}');
            out.push('@');
            if lower_after.starts_with("everyone") || lower_after.starts_with("here") {
                out.push('\u{200B}');
            }
        } else if lower_after.starts_with("everyone") || lower_after.starts_with("here") {
            out.push('@');
            out.push('\u{200B}');
        } else {
            out.push('@');
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn slack_payload(event: &AlertEvent) -> serde_json::Value {
    let severity = match event.status {
        mw_core::observability::AlertStatus::Firing => "danger",
        mw_core::observability::AlertStatus::Resolved => "good",
    };
    json!({
        "attachments": [{
            "color": severity,
            "title": format!("ModelWarden Alert: {}", neutralize_slack_mentions(&event.rule_name)),
            "text": neutralize_slack_mentions(&event.message),
            "fields": [
                {"title": "Metric", "value": format!("{:?}", event.metric_type), "short": true},
                {"title": "Value", "value": format!("{:.2}", event.metric_value), "short": true},
                {"title": "Threshold", "value": format!("{:.2}", event.threshold), "short": true},
                {"title": "Status", "value": format!("{:?}", event.status), "short": true},
            ],
            "ts": event.triggered_at,
        }]
    })
}

fn discord_payload(event: &AlertEvent) -> serde_json::Value {
    let color = match event.status {
        mw_core::observability::AlertStatus::Firing => 0xFF0000,
        mw_core::observability::AlertStatus::Resolved => 0x00FF00,
    };
    json!({
        "allowed_mentions": { "parse": [] },
        "embeds": [{
            "title": format!("ModelWarden Alert: {}", neutralize_discord_mentions(&event.rule_name)),
            "description": neutralize_discord_mentions(&event.message),
            "color": color,
            "fields": [
                {"name": "Metric", "value": format!("{:?}", event.metric_type), "inline": true},
                {"name": "Value", "value": format!("{:.2}", event.metric_value), "inline": true},
                {"name": "Threshold", "value": format!("{:.2}", event.threshold), "inline": true},
                {"name": "Status", "value": format!("{:?}", event.status), "inline": true},
            ],
            "timestamp": chrono::DateTime::from_timestamp(event.triggered_at, 0)
                .map(|timestamp| timestamp.to_rfc3339()),
        }]
    })
}

#[async_trait]
impl NotificationSender for SlackSender {
    fn channel_kind(&self) -> AlertChannel {
        AlertChannel::Slack
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError> {
        require_prepared(&self.config)?;
        let event = redact_alert_event(event, &self.redact_keys);
        let payload = slack_payload(&event);
        Self::post(
            &self.client,
            &self.config,
            &self.egress_policy,
            payload,
            Some(&event.id),
        )
        .await
    }
}

impl SlackSender {
    async fn post(
        client: &HttpClient,
        config: &NotificationChannelConfig,
        policy: &EgressPolicy,
        payload: serde_json::Value,
        idempotency_key: Option<&str>,
    ) -> Result<(), NotificationError> {
        send_http_json(
            client,
            config,
            policy,
            config.endpoint.trim(),
            &payload,
            "Slack",
            idempotency_key,
        )
        .await
    }
}

pub struct DiscordSender {
    config: NotificationChannelConfig,
    egress_policy: EgressPolicy,
    redact_keys: Vec<String>,
    client: HttpClient,
}

impl DiscordSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self::with_policy(config, EgressPolicy::strict_public(), Vec::new())
    }

    pub fn with_policy(
        config: NotificationChannelConfig,
        egress_policy: EgressPolicy,
        redact_keys: Vec<String>,
    ) -> Self {
        let client = http_client(config.timeout_ms, &egress_policy);
        Self {
            config,
            egress_policy,
            redact_keys,
            client,
        }
    }
}

#[async_trait]
impl NotificationSender for DiscordSender {
    fn channel_kind(&self) -> AlertChannel {
        AlertChannel::Discord
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError> {
        require_prepared(&self.config)?;
        let event = redact_alert_event(event, &self.redact_keys);
        let payload = discord_payload(&event);
        send_http_json(
            &self.client,
            &self.config,
            &self.egress_policy,
            self.config.endpoint.trim(),
            &payload,
            "Discord",
            Some(&event.id),
        )
        .await
    }
}

pub struct PagerDutySender {
    config: NotificationChannelConfig,
    egress_policy: EgressPolicy,
    redact_keys: Vec<String>,
    client: HttpClient,
}

impl PagerDutySender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self::with_policy(config, EgressPolicy::strict_public(), Vec::new())
    }

    pub fn with_policy(
        config: NotificationChannelConfig,
        egress_policy: EgressPolicy,
        redact_keys: Vec<String>,
    ) -> Self {
        let client = http_client(config.timeout_ms, &egress_policy);
        Self {
            config,
            egress_policy,
            redact_keys,
            client,
        }
    }

    fn severity(metric_type: &AlertMetricType) -> &'static str {
        match metric_type {
            AlertMetricType::KillSwitchActivated | AlertMetricType::CircuitBreakerTripped => {
                "critical"
            }
            AlertMetricType::BlockRate
            | AlertMetricType::ErrorRate
            | AlertMetricType::JudgeUnavailable
            | AlertMetricType::ProviderUnhealthy
            | AlertMetricType::JudgeProviderUnavailable
            | AlertMetricType::UptimeEndpointDown => "error",
            AlertMetricType::AskRate
            | AlertMetricType::AnomalyBlockRate
            | AlertMetricType::AnomalyErrorRate
            | AlertMetricType::AnomalyLatency
            | AlertMetricType::AnomalyScore
            | AlertMetricType::LicenseExpiryApproaching
            | AlertMetricType::CronJobAlert
            | AlertMetricType::UptimePercentageLow => "warning",
            _ => "info",
        }
    }
}

/// One PagerDuty incident per `(rule_id, metric_type)`, and per raw subject
/// hash for subject alerts, so distinct metrics sharing a rule id (e.g.
/// `anomaly_detection`) and distinct subjects that redact identically never
/// collapse into the same incident. Always derived before redaction and hashed
/// so raw subject text never leaks and the key stays well under 255 bytes.
fn pagerduty_dedup_key(event: &AlertEvent) -> String {
    let Some(subject) = &event.subject else {
        return format!("modelwarden:{}:{:?}", event.rule_id, event.metric_type);
    };
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(subject.as_bytes());
    let hex: String = digest[..16]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!(
        "modelwarden:{}:{:?}:{hex}",
        event.rule_id, event.metric_type
    )
}

/// "[ModelWarden Alert] <rule>", or "[ModelWarden Resolved] <rule>" once an
/// alert has cleared, with the cron job or uptime endpoint when there is one.
fn email_subject(event: &AlertEvent) -> String {
    let kind = match event.status {
        mw_core::observability::AlertStatus::Firing => "Alert",
        mw_core::observability::AlertStatus::Resolved => "Resolved",
    };
    let line = match &event.subject {
        Some(subject) => format!("[ModelWarden {kind}] {}: {subject}", event.rule_name),
        None => format!("[ModelWarden {kind}] {}", event.rule_name),
    };
    // A header is one line: an endpoint name is the user's text.
    line.chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect()
}

#[async_trait]
impl NotificationSender for PagerDutySender {
    fn channel_kind(&self) -> AlertChannel {
        AlertChannel::PagerDuty
    }

    fn name(&self) -> &str {
        &self.config.name
    }

    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError> {
        require_prepared(&self.config)?;
        // O-4: compute dedup_key from the raw event (hashed subject) before
        // redacting display fields so distinct subjects never collide.
        let dedup_key = pagerduty_dedup_key(event);
        let event = redact_alert_event(event, &self.redact_keys);
        let routing_key = self.config.routing_key.as_deref().ok_or_else(|| {
            NotificationError::Config("routing_key required for PagerDuty".into())
        })?;
        let payload = json!({
            "routing_key": routing_key,
            "event_action": match event.status {
                mw_core::observability::AlertStatus::Firing => "trigger",
                mw_core::observability::AlertStatus::Resolved => "resolve",
            },
            "dedup_key": dedup_key,
            "payload": {
                "summary": format!("ModelWarden Alert: {}", event.rule_name),
                "source": "modelwarden-proxy",
                "severity": Self::severity(&event.metric_type),
                "timestamp": chrono::DateTime::from_timestamp(event.triggered_at, 0)
                    .map(|timestamp| timestamp.to_rfc3339()),
                "component": "modelwarden",
                "group": format!("{:?}", event.metric_type),
                "class": "alert",
                "custom_details": {
                    "rule_id": event.rule_id,
                    "rule_name": event.rule_name,
                    "metric_type": format!("{:?}", event.metric_type),
                    "metric_value": event.metric_value,
                    "threshold": event.threshold,
                    "message": event.message,
                },
            },
        });
        let pd_url = if self.config.endpoint.trim().is_empty() {
            "https://events.pagerduty.com/v2/enqueue"
        } else {
            self.config.endpoint.trim()
        };
        send_http_json(
            &self.client,
            &self.config,
            &self.egress_policy,
            pd_url,
            &payload,
            "PagerDuty",
            Some(&event.id),
        )
        .await
    }
}

fn sender_for_channel_with_policy(
    channel: &NotificationChannelConfig,
    egress_policy: &EgressPolicy,
    redact_keys: &[String],
) -> Option<Box<dyn NotificationSender>> {
    if !channel.enabled {
        return None;
    }
    let keys = redact_keys.to_vec();
    Some(match channel.kind {
        AlertChannel::Email => Box::new(EmailSender::with_policy(
            channel.clone(),
            egress_policy.clone(),
            keys,
        )),
        AlertChannel::Webhook => Box::new(WebhookSender::with_policy(
            channel.clone(),
            egress_policy.clone(),
            keys,
        )),
        AlertChannel::Slack => Box::new(SlackSender::with_policy(
            channel.clone(),
            egress_policy.clone(),
            keys,
        )),
        AlertChannel::Discord => Box::new(DiscordSender::with_policy(
            channel.clone(),
            egress_policy.clone(),
            keys,
        )),
        AlertChannel::PagerDuty => Box::new(PagerDutySender::with_policy(
            channel.clone(),
            egress_policy.clone(),
            keys,
        )),
        AlertChannel::History | AlertChannel::Log => return None,
    })
}

struct UnavailableSender {
    name: String,
    kind: AlertChannel,
}

#[async_trait]
impl NotificationSender for UnavailableSender {
    fn channel_kind(&self) -> AlertChannel {
        self.kind
    }
    fn name(&self) -> &str {
        &self.name
    }
    async fn send(&self, _: &AlertEvent) -> Result<(), NotificationError> {
        Err(NotificationError::Config(
            "notification credential source is unavailable".into(),
        ))
    }
}

pub fn build_dispatcher_with_credentials_and_policy_and_redact(
    channels: &[NotificationChannelConfig],
    prepared: &mw_core::notification_credentials::PreparedNotificationCredentials,
    egress_policy: &EgressPolicy,
    redact_keys: &[String],
) -> NotificationDispatcher {
    NotificationDispatcher::with_senders(
        channels
            .iter()
            .filter_map(|channel| {
                if !channel.enabled
                    || matches!(channel.kind, AlertChannel::History | AlertChannel::Log)
                {
                    return None;
                }
                match prepared.resolve(channel) {
                    Ok(resolved) => {
                        sender_for_channel_with_policy(&resolved, egress_policy, redact_keys)
                    }
                    Err(_) => Some(Box::new(UnavailableSender {
                        name: channel.name.clone(),
                        kind: channel.kind,
                    }) as Box<dyn NotificationSender>),
                }
            })
            .collect(),
    )
    .with_retry_policy(2, Duration::from_millis(50))
}

pub fn build_dispatcher_with_credentials(
    channels: &[NotificationChannelConfig],
    prepared: &mw_core::notification_credentials::PreparedNotificationCredentials,
) -> NotificationDispatcher {
    build_dispatcher_with_credentials_and_policy_and_redact(
        channels,
        prepared,
        &EgressPolicy::strict_public(),
        &[],
    )
}

pub fn build_dispatcher(channels: &[NotificationChannelConfig]) -> NotificationDispatcher {
    let policy = EgressPolicy::strict_public();
    NotificationDispatcher::with_senders(
        channels
            .iter()
            .filter_map(|c| sender_for_channel_with_policy(c, &policy, &[]))
            .collect(),
    )
}

pub async fn send_test_notification_with_policy(
    channel: NotificationChannelConfig,
    egress_policy: &EgressPolicy,
    redact_keys: &[String],
) -> Result<(), NotificationTestSendError> {
    if !channel.enabled || matches!(channel.kind, AlertChannel::History | AlertChannel::Log) {
        return Err(NotificationTestSendError::Configuration);
    }
    let event = AlertEvent {
        id: uuid::Uuid::new_v4().to_string(),
        rule_id: "dashboard-test-send".into(),
        rule_name: "Dashboard delivery test".into(),
        metric_type: AlertMetricType::TotalCalls,
        metric_value: 1.0,
        threshold: 0.0,
        comparison: "GreaterThan".into(),
        triggered_at: chrono::Utc::now().timestamp(),
        resolved_at: None,
        status: mw_core::observability::AlertStatus::Firing,
        message: "This is a test notification from the ModelWarden dashboard.".into(),
        subject: None,
    };
    let sender = sender_for_channel_with_policy(&channel, egress_policy, redact_keys)
        .ok_or(NotificationTestSendError::Internal)?;
    sender.send(&event).await.map_err(|error| match error {
        NotificationError::Http(_) => NotificationTestSendError::Http,
        NotificationError::Smtp(_) => NotificationTestSendError::Smtp,
        NotificationError::Serialize(_) => NotificationTestSendError::Serialize,
        NotificationError::Config(_) => NotificationTestSendError::Configuration,
        NotificationError::Timeout(_) => NotificationTestSendError::Timeout,
        NotificationError::Internal(_) => NotificationTestSendError::Internal,
    })
}

/// The dashboard uses the exact runtime sender, one configured channel and a
/// fixed test event. No request body, tool arguments or audit payload is sent.
pub async fn send_test_notification(
    channel: NotificationChannelConfig,
) -> Result<(), NotificationTestSendError> {
    send_test_notification_with_policy(channel, &EgressPolicy::strict_public(), &[]).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::observability::AlertStatus;

    fn test_event() -> AlertEvent {
        AlertEvent {
            id: "test-id".to_string(),
            rule_id: "test-rule".to_string(),
            rule_name: "Test Rule".to_string(),
            metric_type: mw_core::observability::AlertMetricType::BlockRate,
            metric_value: 0.8,
            threshold: 0.5,
            comparison: "GreaterThan".to_string(),
            triggered_at: 1000,
            resolved_at: None,
            status: AlertStatus::Firing,
            message: "Test alert".to_string(),
            subject: None,
        }
    }

    fn email_config() -> NotificationChannelConfig {
        NotificationChannelConfig {
            name: "test-email".to_string(),
            kind: AlertChannel::Email,
            enabled: true,
            endpoint: "localhost".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 5000,
            smtp_port: Some(2525),
            smtp_tls_mode: None,
            smtp_username: Some("test".to_string()),
            smtp_password: Some("test".to_string()),
            smtp_from: Some("test@example.com".to_string()),
            smtp_to: Some(vec!["alerts@example.com".to_string()]),
            routing_key: None,
            credential_refs: Default::default(),
        }
    }

    fn webhook_config() -> NotificationChannelConfig {
        NotificationChannelConfig {
            name: "test-webhook".to_string(),
            kind: AlertChannel::Webhook,
            enabled: true,
            endpoint: "http://127.0.0.1:1/webhook".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        }
    }

    #[test]
    fn smtp_relay_validation_accepts_dns_ipv4_and_ipv6_hosts() {
        for host in ["smtp.example.test", "localhost", "127.0.0.1", "2001:db8::1"] {
            assert!(
                validate_smtp_relay(host, mw_core::config::SmtpTlsMode::Starttls).is_ok(),
                "rejected {host}"
            );
        }
        for host in [
            "",
            "invalid relay host",
            "https://smtp.example.test",
            "smtp.example.test:587",
            "[2001:db8::1]",
            "169.254.169.254",
            "metadata.google.internal.",
        ] {
            assert!(
                validate_smtp_relay(host, mw_core::config::SmtpTlsMode::Starttls).is_err(),
                "accepted {host}"
            );
        }
        assert!(
            validate_smtp_relay("127.0.0.1", mw_core::config::SmtpTlsMode::LoopbackPlain).is_ok()
        );
        assert!(
            validate_smtp_relay(
                "smtp.example.test",
                mw_core::config::SmtpTlsMode::LoopbackPlain
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn disabled_channels_are_skipped() {
        let mut cfg = email_config();
        cfg.enabled = false;
        let dispatcher = build_dispatcher(&[cfg]);
        let event = test_event();
        let results = dispatcher.dispatch_all(&event).await;
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn webhook_sender_fails_on_unreachable() {
        let sender = WebhookSender::new(webhook_config());
        let event = test_event();
        let result = sender.send(&event).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn dispatcher_creates_senders_for_enabled_channels() {
        let dispatcher = build_dispatcher(&[webhook_config()]);
        let event = test_event();
        let results = dispatcher.dispatch(&event, &[AlertChannel::Webhook]).await;
        assert_eq!(results.len(), 1);
        assert!(!results[0].success);
    }

    #[tokio::test]
    async fn slack_sender_uses_slack_format() {
        let config = NotificationChannelConfig {
            name: "test-slack".to_string(),
            kind: AlertChannel::Slack,
            enabled: true,
            endpoint: "http://127.0.0.1:1/slack".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let sender = SlackSender::new(config);
        let result = sender.send(&test_event()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn discord_sender_uses_discord_format() {
        let config = NotificationChannelConfig {
            name: "test-discord".to_string(),
            kind: AlertChannel::Discord,
            enabled: true,
            endpoint: "http://127.0.0.1:1/discord".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let sender = DiscordSender::new(config);
        let result = sender.send(&test_event()).await;
        assert!(result.is_err());
    }

    #[test]
    fn slack_and_discord_payloads_neutralize_mentions() {
        let mut event = test_event();
        event.rule_name = "<!here> @everyone <@U12345>".into();
        event.message = "<!channel> <!everyone> <@!98765> <@&555> <@everyone> @Here alert".into();

        let slack = slack_payload(&event);
        let slack_text = slack.to_string();
        for forbidden in [
            "<!here>",
            "<!channel>",
            "<!everyone>",
            "<@!98765>",
            "<@&555>",
            "<@U12345>",
        ] {
            assert!(
                !slack_text.contains(forbidden),
                "Slack payload must neutralize {forbidden}: {slack_text}"
            );
        }

        let discord = discord_payload(&event);
        assert_eq!(discord["allowed_mentions"]["parse"], json!([]));
        let discord_text = discord.to_string();
        for forbidden in ["@everyone", "@Here", "<@U12345>", "<@!98765>", "<@&555>"] {
            assert!(
                !discord_text.contains(forbidden),
                "Discord payload must neutralize {forbidden}: {discord_text}"
            );
        }
    }

    #[tokio::test]
    async fn pagerduty_sender_requires_routing_key() {
        let config = NotificationChannelConfig {
            name: "test-pd".to_string(),
            kind: AlertChannel::PagerDuty,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let sender = PagerDutySender::new(config);
        let result = sender.send(&test_event()).await;
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("routing_key"));
    }

    #[tokio::test]
    async fn pagerduty_sender_fails_on_unreachable_with_key() {
        let config = NotificationChannelConfig {
            name: "test-pd".to_string(),
            kind: AlertChannel::PagerDuty,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: Some("test-key".to_string()),
            credential_refs: Default::default(),
        };
        let sender = PagerDutySender::new(config);
        let result = sender.send(&test_event()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn pagerduty_severity_maps_correctly() {
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::KillSwitchActivated),
            "critical"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::BlockRate),
            "error"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::AskRate),
            "warning"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::AnomalyScore),
            "warning"
        );
        // Cron and uptime alerts page with a real severity, not "info"
        // (reviewer's DS4 review, 2026-10-18).
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::CronJobAlert),
            "warning"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::UptimeEndpointDown),
            "error"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::UptimePercentageLow),
            "warning"
        );
        assert_eq!(
            PagerDutySender::severity(&AlertMetricType::ConfigChangeDetected),
            "info"
        );
    }

    #[tokio::test]
    async fn build_dispatcher_creates_slack_discord_pd_senders() {
        let slack = NotificationChannelConfig {
            name: "slack".to_string(),
            kind: AlertChannel::Slack,
            enabled: true,
            endpoint: "http://127.0.0.1:1/slack".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let discord = NotificationChannelConfig {
            name: "discord".to_string(),
            kind: AlertChannel::Discord,
            enabled: true,
            endpoint: "http://127.0.0.1:1/discord".to_string(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let pd = NotificationChannelConfig {
            name: "pd".to_string(),
            kind: AlertChannel::PagerDuty,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 1000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: Some("key".to_string()),
            credential_refs: Default::default(),
        };
        let dispatcher = build_dispatcher(&[slack, discord, pd]);
        let event = test_event();
        let results = dispatcher
            .dispatch(
                &event,
                &[
                    AlertChannel::Slack,
                    AlertChannel::Discord,
                    AlertChannel::PagerDuty,
                ],
            )
            .await;
        assert_eq!(results.len(), 3);
    }

    #[tokio::test]
    async fn build_dispatcher_skips_history_and_log() {
        let history = NotificationChannelConfig {
            name: "history".to_string(),
            kind: AlertChannel::History,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 5000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let log = NotificationChannelConfig {
            name: "log".to_string(),
            kind: AlertChannel::Log,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 5000,
            smtp_port: None,
            smtp_tls_mode: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            routing_key: None,
            credential_refs: Default::default(),
        };
        let dispatcher = build_dispatcher(&[history, log]);
        let event = test_event();
        let results = dispatcher.dispatch_all(&event).await;
        assert!(results.is_empty());
    }

    /// A subject alert's PagerDuty incident is its own: distinct metrics
    /// sharing a rule_id and distinct raw subjects (even when redacted forms
    /// collide) never share a dedup key, and raw subjects never appear in the key.
    #[test]
    fn pagerduty_dedup_key_separates_subjects_and_stays_within_255() {
        let mut event = test_event();
        event.rule_id = "anomaly_detection".to_string();
        event.metric_type = AlertMetricType::AnomalyLatency;
        let latency_key = pagerduty_dedup_key(&event);
        assert_eq!(latency_key, "modelwarden:anomaly_detection:AnomalyLatency");
        event.metric_type = AlertMetricType::AnomalyBlockRate;
        let block_key = pagerduty_dedup_key(&event);
        assert_eq!(block_key, "modelwarden:anomaly_detection:AnomalyBlockRate");
        assert_ne!(latency_key, block_key);

        event.rule_id = "test-rule".to_string();
        event.metric_type = AlertMetricType::UptimeEndpointDown;
        event.subject = Some("api-sk-secret-alpha-1234567890".to_string());
        let key_a = pagerduty_dedup_key(&event);
        assert!(key_a.starts_with("modelwarden:test-rule:UptimeEndpointDown:"));
        assert!(!key_a.contains("secret-alpha"));
        assert!(key_a.len() <= 255);

        event.subject = Some("api-sk-secret-bravo-1234567890".to_string());
        let key_b = pagerduty_dedup_key(&event);
        assert_ne!(key_a, key_b, "distinct raw subjects must never collide");

        let long = "endpoint ".repeat(40);
        event.subject = Some(long.clone());
        let key_long_a = pagerduty_dedup_key(&event);
        assert!(key_long_a.len() <= 255);
        assert!(!key_long_a.contains("endpoint"));
        event.subject = Some(long + "x");
        assert_ne!(
            pagerduty_dedup_key(&event),
            key_long_a,
            "distinct long subjects stay distinct"
        );
    }

    #[test]
    fn email_subject_says_resolved_and_names_the_subject() {
        let mut event = test_event();
        assert_eq!(email_subject(&event), "[ModelWarden Alert] Test Rule");
        event.subject = Some("api-a".to_string());
        assert_eq!(
            email_subject(&event),
            "[ModelWarden Alert] Test Rule: api-a"
        );
        event.status = AlertStatus::Resolved;
        assert_eq!(
            email_subject(&event),
            "[ModelWarden Resolved] Test Rule: api-a"
        );
        event.subject = Some("api\r\nBcc: someone@example.test".to_string());
        assert_eq!(
            email_subject(&event),
            "[ModelWarden Resolved] Test Rule: api  Bcc: someone@example.test"
        );
    }

    #[tokio::test]
    async fn strict_egress_policy_blocks_metadata_and_loopback_notifications_before_connect() {
        for url in [
            "http://169.254.169.254/latest/meta-data",
            "http://168.63.129.16/machine",
            "http://[::ffff:169.254.169.254]/latest",
            "http://127.0.0.1:9999/webhook",
            "https://metadata.google.internal/computeMetadata/v1/",
        ] {
            let mut cfg = webhook_config();
            cfg.endpoint = url.to_string();
            let err = send_test_notification(cfg).await.unwrap_err();
            assert_eq!(err, NotificationTestSendError::Configuration, "{url}");
        }
    }

    #[tokio::test]
    async fn notification_senders_redact_secrets_urls_and_custom_keys() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<String>();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = stream.read(&mut buf).await.unwrap();
            let _ = tx.send(String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = stream
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
                .await;
        });

        let mut cfg = webhook_config();
        cfg.endpoint = format!("http://{addr}/hook");
        let sender = WebhookSender::with_policy(
            cfg,
            EgressPolicy::loopback_for_test(),
            vec!["custom_leak_canary".into()],
        );
        let mut ev = test_event();
        ev.rule_name = concat!("JudgeDown sk-a", "nt-api03-SecretCanary12345").into();
        ev.message = "judge@https://user:topsecret@judge.internal:8443/v1?api_key=abc#frag custom_leak_canary=SECRET_CANARY_999".into();
        ev.subject = Some("https://admin:pw@internal.corp/secret?t=1".into());
        sender.send(&ev).await.unwrap();
        let raw = rx.await.unwrap();
        for forbidden in [
            "topsecret",
            "SecretCanary12345",
            "SECRET_CANARY_999",
            "api_key=abc",
            "admin:pw",
        ] {
            assert!(!raw.contains(forbidden), "leaked {forbidden} in {raw}");
        }
        server.abort();
    }

    #[tokio::test]
    async fn unauthenticated_plain_smtp_mode_sends_without_auth_or_starttls() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (saw_auth_tx, saw_auth_rx) = tokio::sync::oneshot::channel::<bool>();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let (read, mut write) = socket.into_split();
            let mut reader = BufReader::new(read);
            let _ = write.write_all(b"220 localhost ESMTP plain\r\n").await;
            let mut line = String::new();
            let mut saw_auth = false;
            loop {
                line.clear();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break;
                }
                if line.starts_with("EHLO") || line.starts_with("HELO") {
                    let _ = write.write_all(b"250 OK\r\n").await;
                } else if line.starts_with("AUTH") {
                    saw_auth = true;
                    let _ = write.write_all(b"502 not supported\r\n").await;
                } else if line.starts_with("MAIL FROM") || line.starts_with("RCPT TO") {
                    let _ = write.write_all(b"250 OK\r\n").await;
                } else if line.starts_with("DATA") {
                    let _ = write.write_all(b"354 Go ahead\r\n").await;
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 || line == ".\r\n" {
                            break;
                        }
                    }
                    let _ = write.write_all(b"250 Queued\r\n").await;
                } else if line.starts_with("QUIT") {
                    let _ = write.write_all(b"221 Bye\r\n").await;
                    break;
                }
            }
            let _ = saw_auth_tx.send(saw_auth);
        });

        let mut cfg = email_config();
        cfg.endpoint = "127.0.0.1".into();
        cfg.smtp_port = Some(addr.port());
        cfg.smtp_tls_mode = Some(mw_core::config::SmtpTlsMode::LoopbackPlain);
        cfg.smtp_username = None;
        cfg.smtp_password = None;
        send_test_notification_with_policy(cfg, &EgressPolicy::loopback_for_test(), &[])
            .await
            .unwrap();
        assert!(
            !saw_auth_rx.await.unwrap(),
            "unauthenticated plain SMTP must not send AUTH"
        );
        let _ = server.await;
    }

    #[tokio::test]
    async fn smtp_starttls_and_implicit_tls_pin_resolved_ip_and_preserve_sni() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

        for (mode_label, tls_mode) in [
            ("starttls", mw_core::config::SmtpTlsMode::Starttls),
            ("tls", mw_core::config::SmtpTlsMode::Tls),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (sni_tx, sni_rx) = tokio::sync::oneshot::channel::<Option<String>>();
            let server = tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                if tls_mode == mw_core::config::SmtpTlsMode::Starttls {
                    let (read, mut write) = stream.split();
                    let mut reader = BufReader::new(read);
                    let _ = write
                        .write_all(b"220 smtp-pin.example.test ESMTP\r\n")
                        .await;
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let cmd = line.trim_end().to_string();
                        line.clear();
                        if cmd.starts_with("EHLO") {
                            let _ = write
                                .write_all(b"250-smtp-pin.example.test\r\n250 STARTTLS\r\n")
                                .await;
                        } else if cmd == "STARTTLS" {
                            let _ = write.write_all(b"220 2.0.0 Ready\r\n").await;
                            break;
                        }
                    }
                }
                let acceptor = tokio_rustls::LazyConfigAcceptor::new(
                    tokio_rustls::rustls::server::Acceptor::default(),
                    stream,
                );
                let sni = match acceptor.await {
                    Ok(start) => start.client_hello().server_name().map(str::to_string),
                    Err(_) => None,
                };
                let _ = sni_tx.send(sni);
            });

            let lookups = Arc::new(AtomicUsize::new(0));
            let lookups_clone = lookups.clone();
            let policy = EgressPolicy::loopback_for_test().with_lookup(Arc::new(move |_, p| {
                let n = lookups_clone.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    assert_eq!(n, 0, "SMTP must resolve DNS only once");
                    Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p)])
                })
            }));

            let mut cfg = email_config();
            // `.example.test` would fail OS DNS lookup; only pinned `custom_lookup` works.
            cfg.endpoint = "smtp-pin.example.test".into();
            cfg.smtp_port = Some(port);
            cfg.smtp_tls_mode = Some(tls_mode);
            cfg.smtp_username = None;
            cfg.smtp_password = None;
            let res = send_test_notification_with_policy(cfg, &policy, &[]).await;
            assert!(
                res.is_err(),
                "handshake cleanly closes after SNI inspection"
            );
            assert_eq!(
                sni_rx.await.unwrap().as_deref(),
                Some("smtp-pin.example.test"),
                "mode={mode_label} must preserve hostname SNI while dialing pinned IP"
            );
            assert_eq!(lookups.load(Ordering::SeqCst), 1);
            let _ = server.await;
        }
    }

    #[tokio::test]
    async fn notification_hostname_on_blocked_local_port_rejected_with_allow_loopback() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let blocked_port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = hits.clone();
        let server = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                hits_clone.fetch_add(1, Ordering::SeqCst);
            }
        });

        let policy = EgressPolicy::loopback_for_test()
            .with_blocked_local_port(blocked_port)
            .with_lookup(Arc::new(|_, port| {
                Box::pin(
                    async move { Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]) },
                )
            }));
        let mut cfg = webhook_config();
        cfg.endpoint = format!("http://self-alias.example.test:{blocked_port}/admin");
        let err = send_test_notification_with_policy(cfg, &policy, &[])
            .await
            .unwrap_err();
        assert_eq!(err, NotificationTestSendError::Configuration);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
        server.abort();
    }

    #[tokio::test]
    async fn smtp_relay_blocks_forbidden_literals_and_post_dns_rebound_ips() {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        use std::sync::Arc;

        let strict = EgressPolicy::strict_public();
        for forbidden in [
            "169.254.169.254",
            "::169.254.169.254",
            "168.63.129.16",
            "::168.63.129.16",
            "10.0.0.1",
            "::10.0.0.1",
            "fe80::1",
            "metadata.google.internal",
        ] {
            let mut cfg = email_config();
            cfg.endpoint = forbidden.into();
            cfg.smtp_port = Some(587);
            let sender = EmailSender::with_policy(cfg, strict.clone(), Vec::new());
            let err = sender.send(&test_event()).await.unwrap_err();
            assert!(
                matches!(err, NotificationError::Config(_)),
                "expected Config SSRF rejection for {forbidden}, got {err:?}"
            );
        }

        let public = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 587);
        for rebound_ip in [
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            "::169.254.169.254".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(168, 63, 129, 16)),
            "::168.63.129.16".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5)),
            "::10.0.0.5".parse().unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "::127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
        ] {
            let rebound = SocketAddr::new(rebound_ip, 587);
            let policy = EgressPolicy::strict_public().with_lookup(Arc::new(move |_, _| {
                Box::pin(async move { Ok(vec![public, rebound]) })
            }));
            let err = policy
                .resolve_socket_addrs("smtp.example.test", 587)
                .await
                .unwrap_err();
            assert!(
                !matches!(
                    err,
                    mw_core::egress_policy::EgressPolicyError::DnsResolutionFailed(_)
                ),
                "expected post-DNS SSRF rejection for rebound IP {rebound_ip}, got {err:?}"
            );
        }
    }
}
