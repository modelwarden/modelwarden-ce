use async_trait::async_trait;

use crate::config::NotificationChannelConfig;
use crate::observability::{AlertChannel, AlertEvent};

#[async_trait]
pub trait NotificationSender: Send + Sync {
    fn channel_kind(&self) -> AlertChannel;
    fn name(&self) -> &str;
    async fn send(&self, event: &AlertEvent) -> Result<(), NotificationError>;
}

#[derive(Debug, Clone)]
pub struct NotificationResult {
    pub channel_name: String,
    pub channel_kind: AlertChannel,
    pub success: bool,
    pub error: Option<NotificationErrorKind>,
}

pub struct NotificationDispatcher {
    senders: Vec<Box<dyn NotificationSender>>,
}

impl NotificationDispatcher {
    pub fn empty() -> Self {
        Self {
            senders: Vec::new(),
        }
    }

    pub fn from_config(_channels: &[NotificationChannelConfig]) -> Self {
        // Stub: actual sender construction happens in mw-proxy's build_dispatcher()
        Self::empty()
    }

    pub fn with_senders(senders: Vec<Box<dyn NotificationSender>>) -> Self {
        Self { senders }
    }

    pub async fn dispatch(
        &self,
        event: &AlertEvent,
        entitled_channels: &[AlertChannel],
    ) -> Vec<NotificationResult> {
        let mut results = Vec::new();
        let mut tasks = Vec::new();
        for sender in &self.senders {
            if !entitled_channels.contains(&sender.channel_kind()) {
                continue;
            }
            let sender_name = sender.name().to_string();
            let sender_kind = sender.channel_kind();
            let event = event.clone();
            tasks.push(async move {
                match sender.send(&event).await {
                    Ok(()) => NotificationResult {
                        channel_name: sender_name,
                        channel_kind: sender_kind,
                        success: true,
                        error: None,
                    },
                    Err(e) => NotificationResult {
                        channel_name: sender_name,
                        channel_kind: sender_kind,
                        success: false,
                        error: Some(e.kind()),
                    },
                }
            });
        }
        for task in tasks {
            results.push(task.await);
        }
        results
    }

    pub async fn dispatch_all(&self, event: &AlertEvent) -> Vec<NotificationResult> {
        let mut results = Vec::new();
        for sender in &self.senders {
            let sender_name = sender.name().to_string();
            let sender_kind = sender.channel_kind();
            let event = event.clone();
            match sender.send(&event).await {
                Ok(()) => results.push(NotificationResult {
                    channel_name: sender_name,
                    channel_kind: sender_kind,
                    success: true,
                    error: None,
                }),
                Err(e) => results.push(NotificationResult {
                    channel_name: sender_name,
                    channel_kind: sender_kind,
                    success: false,
                    error: Some(e.kind()),
                }),
            }
        }
        results
    }
}

/// Credential-free failure classification retained after notification dispatch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationErrorKind {
    Configuration,
    Http,
    Smtp,
    Timeout,
    Serialize,
    Internal,
}

#[derive(Debug, thiserror::Error)]
pub enum NotificationError {
    #[error("HTTP error: {0}")]
    Http(String),
    #[error("SMTP error: {0}")]
    Smtp(String),
    #[error("Serialization error: {0}")]
    Serialize(String),
    #[error("Configuration error: {0}")]
    Config(String),
    #[error("Timeout: {0}")]
    Timeout(String),
    #[error("Internal notification error: {0}")]
    Internal(String),
}

impl NotificationError {
    pub fn kind(&self) -> NotificationErrorKind {
        match self {
            Self::Config(_) => NotificationErrorKind::Configuration,
            Self::Http(_) => NotificationErrorKind::Http,
            Self::Smtp(_) => NotificationErrorKind::Smtp,
            Self::Timeout(_) => NotificationErrorKind::Timeout,
            Self::Serialize(_) => NotificationErrorKind::Serialize,
            Self::Internal(_) => NotificationErrorKind::Internal,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestSender {
        kind: AlertChannel,
    }

    #[async_trait]
    impl NotificationSender for TestSender {
        fn channel_kind(&self) -> AlertChannel {
            self.kind
        }

        fn name(&self) -> &str {
            "test-sender"
        }

        async fn send(&self, _event: &AlertEvent) -> Result<(), NotificationError> {
            Ok(())
        }
    }

    struct FailureSender(NotificationErrorKind);

    #[async_trait]
    impl NotificationSender for FailureSender {
        fn channel_kind(&self) -> AlertChannel {
            AlertChannel::Webhook
        }
        fn name(&self) -> &str {
            "failure sender"
        }
        async fn send(&self, _: &AlertEvent) -> Result<(), NotificationError> {
            let secret = "PRIVATE_TRANSPORT_CAUSE_CANARY".to_owned();
            Err(match self.0 {
                NotificationErrorKind::Configuration => NotificationError::Config(secret),
                NotificationErrorKind::Http => NotificationError::Http(secret),
                NotificationErrorKind::Smtp => NotificationError::Smtp(secret),
                NotificationErrorKind::Timeout => NotificationError::Timeout(secret),
                NotificationErrorKind::Serialize => NotificationError::Serialize(secret),
                NotificationErrorKind::Internal => NotificationError::Internal(secret),
            })
        }
    }

    #[tokio::test]
    async fn both_dispatch_paths_preserve_failure_kind_and_discard_raw_cause() {
        use NotificationErrorKind::*;
        let kinds = [Configuration, Http, Smtp, Timeout, Serialize, Internal];
        let dispatcher = NotificationDispatcher::with_senders(
            kinds
                .iter()
                .map(|kind| Box::new(FailureSender(*kind)) as Box<dyn NotificationSender>)
                .collect(),
        );
        let event = AlertEvent {
            id: "test".into(),
            rule_id: "test".into(),
            rule_name: "test".into(),
            metric_type: crate::observability::AlertMetricType::TotalCalls,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "test".into(),
            subject: None,
        };
        for results in [
            dispatcher.dispatch(&event, &[AlertChannel::Webhook]).await,
            dispatcher.dispatch_all(&event).await,
        ] {
            assert_eq!(results.len(), kinds.len());
            for (result, kind) in results.iter().zip(kinds) {
                assert!(!result.success);
                assert_eq!(result.error, Some(kind));
                assert_eq!(result.channel_kind, AlertChannel::Webhook);
            }
            assert!(!format!("{results:?}").contains("PRIVATE_TRANSPORT_CAUSE_CANARY"));
        }
        assert!(
            dispatcher
                .dispatch(&event, &[AlertChannel::Email])
                .await
                .is_empty()
        );
    }

    #[tokio::test]
    async fn empty_dispatcher_returns_empty_results() {
        let dispatcher = NotificationDispatcher::empty();
        let event = AlertEvent {
            id: "test".to_string(),
            rule_id: "test".to_string(),
            rule_name: "test".to_string(),
            metric_type: crate::observability::AlertMetricType::BlockRate,
            metric_value: 0.5,
            threshold: 0.5,
            comparison: "GreaterThan".to_string(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "test".to_string(),
            subject: None,
        };
        let results = dispatcher.dispatch(&event, &[AlertChannel::Email]).await;
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn dispatcher_sends_to_matching_channels() {
        let sender = TestSender {
            kind: AlertChannel::Email,
        };
        let dispatcher = NotificationDispatcher::with_senders(vec![Box::new(sender)]);
        let event = AlertEvent {
            id: "test".to_string(),
            rule_id: "test".to_string(),
            rule_name: "test".to_string(),
            metric_type: crate::observability::AlertMetricType::BlockRate,
            metric_value: 0.5,
            threshold: 0.5,
            comparison: "GreaterThan".to_string(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "test".to_string(),
            subject: None,
        };
        let results = dispatcher.dispatch(&event, &[AlertChannel::Email]).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].success);
    }

    #[tokio::test]
    async fn dispatcher_handles_multiple_senders() {
        let email = TestSender {
            kind: AlertChannel::Email,
        };
        let webhook = TestSender {
            kind: AlertChannel::Webhook,
        };
        let dispatcher =
            NotificationDispatcher::with_senders(vec![Box::new(email), Box::new(webhook)]);
        let event = AlertEvent {
            id: "test".to_string(),
            rule_id: "test".to_string(),
            rule_name: "test".to_string(),
            metric_type: crate::observability::AlertMetricType::BlockRate,
            metric_value: 0.5,
            threshold: 0.5,
            comparison: "GreaterThan".to_string(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "test".to_string(),
            subject: None,
        };
        let results = dispatcher
            .dispatch(&event, &[AlertChannel::Email, AlertChannel::Webhook])
            .await;
        assert_eq!(results.len(), 2);
        assert!(results.iter().all(|r| r.success));
    }
}
