use std::time::Duration;

use async_trait::async_trait;
use mw_core::config::NotificationChannelConfig;
use mw_core::notifications::{NotificationDispatcher, NotificationError, NotificationSender};
use mw_core::observability::{AlertChannel, AlertEvent, AlertMetricType};
use serde_json::json;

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

type HttpClient = Result<reqwest::Client, reqwest::Error>;

fn http_client(timeout_ms: u64) -> HttpClient {
    reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms))
        // Destination URLs, arbitrary headers and bodies can all carry secrets.
        // A redirect is a delivery failure, never authority to forward them.
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

fn http_request(
    client: &HttpClient,
    config: &NotificationChannelConfig,
    endpoint: &str,
) -> Result<reqwest::RequestBuilder, NotificationError> {
    require_prepared(config)?;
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
    Ok(client.post(endpoint).headers(headers))
}

fn validate_smtp_relay(host: &str) -> Result<(), NotificationError> {
    tokio_rustls::rustls::pki_types::ServerName::try_from(host)
        .map(|_| ())
        .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))
}

pub struct EmailSender {
    config: NotificationChannelConfig,
}

impl EmailSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        Self { config }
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
        use lettre::{Message, Transport, transport::smtp::authentication::Credentials};

        let host = self.config.endpoint.trim();
        validate_smtp_relay(host)?;
        let port = self.config.smtp_port.unwrap_or(587);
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

        let subject = email_subject(event);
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

        let creds = Credentials::new(username.to_string(), password.to_string());
        let mailer = SmtpTransport::starttls_relay(host)
            .map_err(|_| NotificationError::Config("invalid SMTP relay".into()))?
            .port(port)
            .credentials(creds)
            .timeout(Some(Duration::from_millis(self.config.timeout_ms)))
            .build();

        tokio::task::spawn_blocking(move || {
            mailer.send(&email).map(|_| ()).map_err(|error| {
                if error.is_timeout() {
                    NotificationError::Timeout("SMTP delivery timed out".into())
                } else {
                    NotificationError::Smtp("SMTP transport failed".into())
                }
            })
        })
        .await
        .map_err(|_| NotificationError::Internal("SMTP worker stopped".into()))?
    }
}

pub struct WebhookSender {
    config: NotificationChannelConfig,
    client: HttpClient,
}

impl WebhookSender {
    pub fn new(config: NotificationChannelConfig) -> Self {
        let client = http_client(config.timeout_ms);
        Self { config, client }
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

        let request =
            http_request(&self.client, &self.config, self.config.endpoint.trim())?.json(&payload);

        let response = request.send().await.map_err(http_notification_error)?;

        if !response.status().is_success() {
            return Err(NotificationError::Http(format!(
                "webhook returned {}",
                response.status()
            )));
        }

        Ok(())
    }
}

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

fn sender_for_channel(channel: &NotificationChannelConfig) -> Option<Box<dyn NotificationSender>> {
    if !channel.enabled {
        return None;
    }
    Some(match channel.kind {
        AlertChannel::Email => Box::new(EmailSender::new(channel.clone())),
        AlertChannel::Webhook => Box::new(WebhookSender::new(channel.clone())),
        _ => return None,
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

pub fn build_dispatcher_with_credentials(
    channels: &[NotificationChannelConfig],
    prepared: &mw_core::notification_credentials::PreparedNotificationCredentials,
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
                    Ok(resolved) => sender_for_channel(&resolved),
                    Err(_) => Some(Box::new(UnavailableSender {
                        name: channel.name.clone(),
                        kind: channel.kind,
                    }) as Box<dyn NotificationSender>),
                }
            })
            .collect(),
    )
}

pub fn build_dispatcher(channels: &[NotificationChannelConfig]) -> NotificationDispatcher {
    NotificationDispatcher::with_senders(channels.iter().filter_map(sender_for_channel).collect())
}

/// The dashboard uses the exact runtime sender, one configured channel and a
/// fixed test event. No request body, tool arguments or audit payload is sent.
pub async fn send_test_notification(
    channel: NotificationChannelConfig,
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
    let sender = sender_for_channel(&channel).ok_or(NotificationTestSendError::Internal)?;
    sender.send(&event).await.map_err(|error| match error {
        NotificationError::Http(_) => NotificationTestSendError::Http,
        NotificationError::Smtp(_) => NotificationTestSendError::Smtp,
        NotificationError::Serialize(_) => NotificationTestSendError::Serialize,
        NotificationError::Config(_) => NotificationTestSendError::Configuration,
        NotificationError::Timeout(_) => NotificationTestSendError::Timeout,
        NotificationError::Internal(_) => NotificationTestSendError::Internal,
    })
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
            smtp_username: Some("test".to_string()),
            smtp_password: Some("test".to_string()),
            smtp_from: Some("test@example.com".to_string()),
            smtp_to: Some(vec!["alerts@example.com".to_string()]),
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
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            credential_refs: Default::default(),
        }
    }

    #[test]
    fn smtp_relay_validation_accepts_dns_ipv4_and_ipv6_hosts() {
        for host in ["smtp.example.test", "localhost", "127.0.0.1", "2001:db8::1"] {
            assert!(validate_smtp_relay(host).is_ok(), "rejected {host}");
        }
        for host in [
            "",
            "invalid relay host",
            "https://smtp.example.test",
            "smtp.example.test:587",
            "[2001:db8::1]",
        ] {
            assert!(validate_smtp_relay(host).is_err(), "accepted {host}");
        }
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
    async fn build_dispatcher_skips_history_and_log() {
        let history = NotificationChannelConfig {
            name: "history".to_string(),
            kind: AlertChannel::History,
            enabled: true,
            endpoint: String::new(),
            headers: std::collections::HashMap::new(),
            timeout_ms: 5000,
            smtp_port: None,
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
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
            smtp_username: None,
            smtp_password: None,
            smtp_from: None,
            smtp_to: None,
            credential_refs: Default::default(),
        };
        let dispatcher = build_dispatcher(&[history, log]);
        let event = test_event();
        let results = dispatcher.dispatch_all(&event).await;
        assert!(results.is_empty());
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
}
