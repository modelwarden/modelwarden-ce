use std::sync::Arc;
use std::time::Duration;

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

#[derive(Clone)]
pub struct NotificationDispatcher {
    senders: Vec<Arc<dyn NotificationSender>>,
    max_retries: usize,
    retry_base_delay: Duration,
}

impl NotificationDispatcher {
    pub fn empty() -> Self {
        Self {
            senders: Vec::new(),
            max_retries: 0,
            retry_base_delay: Duration::from_millis(50),
        }
    }

    pub fn from_config(_channels: &[NotificationChannelConfig]) -> Self {
        // Stub: actual sender construction happens in mw-proxy's build_dispatcher()
        Self::empty()
    }

    pub fn with_senders(senders: Vec<Box<dyn NotificationSender>>) -> Self {
        Self {
            senders: senders.into_iter().map(Arc::from).collect(),
            max_retries: 0,
            retry_base_delay: Duration::from_millis(50),
        }
    }

    pub fn with_retry_policy(mut self, max_retries: usize, retry_base_delay: Duration) -> Self {
        self.max_retries = max_retries.min(5);
        self.retry_base_delay = retry_base_delay.min(Duration::from_secs(5));
        self
    }

    async fn send_with_retries(
        sender: Arc<dyn NotificationSender>,
        event: Arc<AlertEvent>,
        max_retries: usize,
        retry_base_delay: Duration,
    ) -> NotificationResult {
        let sender_name = sender.name().to_string();
        let sender_kind = sender.channel_kind();
        let mut attempt = 0usize;
        loop {
            match sender.send(&event).await {
                Ok(()) => {
                    return NotificationResult {
                        channel_name: sender_name,
                        channel_kind: sender_kind,
                        success: true,
                        error: None,
                    };
                }
                Err(e) => {
                    if attempt < max_retries && e.is_retryable() {
                        let shift = attempt.min(5) as u32;
                        let delay = retry_base_delay.saturating_mul(1_u32 << shift);
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        attempt += 1;
                        continue;
                    }
                    return NotificationResult {
                        channel_name: sender_name,
                        channel_kind: sender_kind,
                        success: false,
                        error: Some(e.kind()),
                    };
                }
            }
        }
    }

    async fn dispatch_matching<F>(
        &self,
        event: &AlertEvent,
        predicate: F,
    ) -> Vec<NotificationResult>
    where
        F: Fn(&dyn NotificationSender) -> bool,
    {
        let mut set = tokio::task::JoinSet::new();
        let shared_event = Arc::new(event.clone());
        let mut selected = Vec::new();
        for sender in &self.senders {
            if predicate(sender.as_ref()) {
                selected.push((
                    sender.clone(),
                    sender.name().to_string(),
                    sender.channel_kind(),
                ));
            }
        }
        let mut task_meta = std::collections::HashMap::with_capacity(selected.len());
        for (idx, (sender, name, kind)) in selected.into_iter().enumerate() {
            let ev = shared_event.clone();
            let max_retries = self.max_retries;
            let base_delay = self.retry_base_delay;
            let task_name = name.clone();
            let handle = set.spawn(async move {
                (
                    idx,
                    name,
                    kind,
                    Self::send_with_retries(sender, ev, max_retries, base_delay).await,
                )
            });
            task_meta.insert(handle.id(), (idx, task_name, kind));
        }
        let mut ordered = Vec::new();
        while let Some(joined) = set.join_next_with_id().await {
            match joined {
                Ok((_, (idx, _, _, res))) => ordered.push((idx, res)),
                Err(err) => {
                    // R53-A1: Surface panicked/cancelled sender tasks as Internal failure results.
                    tracing::error!(error = %err, "notification dispatch task panicked or cancelled");
                    if let Some((idx, channel_name, channel_kind)) = task_meta.remove(&err.id()) {
                        ordered.push((
                            idx,
                            NotificationResult {
                                channel_name,
                                channel_kind,
                                success: false,
                                error: Some(NotificationErrorKind::Internal),
                            },
                        ));
                    }
                }
            }
        }
        ordered.sort_by_key(|(idx, _)| *idx);
        ordered.into_iter().map(|(_, res)| res).collect()
    }

    pub async fn dispatch(
        &self,
        event: &AlertEvent,
        entitled_channels: &[AlertChannel],
    ) -> Vec<NotificationResult> {
        self.dispatch_matching(event, |sender| {
            entitled_channels.contains(&sender.channel_kind())
        })
        .await
    }

    pub async fn dispatch_all(&self, event: &AlertEvent) -> Vec<NotificationResult> {
        self.dispatch_matching(event, |_| true).await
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

    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Http(_) | Self::Smtp(_) | Self::Timeout(_))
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
    async fn dispatcher_skips_non_entitled_channels() {
        let sender = TestSender {
            kind: AlertChannel::Slack,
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
        assert!(results.is_empty());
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

    #[tokio::test]
    async fn dispatch_runs_senders_concurrently_without_sequential_head_of_line_stall() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct SlowSender {
            kind: AlertChannel,
            delay: Duration,
            in_flight: Arc<AtomicUsize>,
            max_concurrent: Arc<AtomicUsize>,
        }
        #[async_trait]
        impl NotificationSender for SlowSender {
            fn channel_kind(&self) -> AlertChannel {
                self.kind
            }
            fn name(&self) -> &str {
                "slow"
            }
            async fn send(&self, _event: &AlertEvent) -> Result<(), NotificationError> {
                let current = self.in_flight.fetch_add(1, Ordering::AcqRel) + 1;
                self.max_concurrent.fetch_max(current, Ordering::AcqRel);
                tokio::time::sleep(self.delay).await;
                self.in_flight.fetch_sub(1, Ordering::AcqRel);
                Ok(())
            }
        }
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let senders: Vec<Box<dyn NotificationSender>> =
            [AlertChannel::Webhook, AlertChannel::Slack]
                .into_iter()
                .map(|kind| {
                    Box::new(SlowSender {
                        kind,
                        delay: Duration::from_millis(120),
                        in_flight: in_flight.clone(),
                        max_concurrent: max_concurrent.clone(),
                    }) as Box<dyn NotificationSender>
                })
                .collect();
        let dispatcher = NotificationDispatcher::with_senders(senders);
        let event = AlertEvent {
            id: "conc".into(),
            rule_id: "r".into(),
            rule_name: "r".into(),
            metric_type: crate::observability::AlertMetricType::TotalCalls,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "msg".into(),
            subject: None,
        };
        let started = std::time::Instant::now();
        let results = dispatcher
            .dispatch(&event, &[AlertChannel::Webhook, AlertChannel::Slack])
            .await;
        assert_eq!(results.len(), 2);
        assert_eq!(max_concurrent.load(Ordering::Acquire), 2);
        assert!(
            started.elapsed() < Duration::from_millis(220),
            "sequential delay would take >=240ms, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn dispatch_retries_retryable_errors_with_backoff_and_skips_config_errors() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct FlakySender {
            kind: AlertChannel,
            attempts: Arc<AtomicUsize>,
            fail_count: usize,
            is_config: bool,
        }
        #[async_trait]
        impl NotificationSender for FlakySender {
            fn channel_kind(&self) -> AlertChannel {
                self.kind
            }
            fn name(&self) -> &str {
                "flaky"
            }
            async fn send(&self, _event: &AlertEvent) -> Result<(), NotificationError> {
                let n = self.attempts.fetch_add(1, Ordering::AcqRel);
                if self.is_config {
                    return Err(NotificationError::Config("bad cfg".into()));
                }
                if n < self.fail_count {
                    Err(NotificationError::Http("transient 503".into()))
                } else {
                    Ok(())
                }
            }
        }
        let flaky_attempts = Arc::new(AtomicUsize::new(0));
        let config_attempts = Arc::new(AtomicUsize::new(0));
        let dispatcher = NotificationDispatcher::with_senders(vec![
            Box::new(FlakySender {
                kind: AlertChannel::Webhook,
                attempts: flaky_attempts.clone(),
                fail_count: 2,
                is_config: false,
            }),
            Box::new(FlakySender {
                kind: AlertChannel::Slack,
                attempts: config_attempts.clone(),
                fail_count: 5,
                is_config: true,
            }),
        ])
        .with_retry_policy(2, Duration::from_millis(5));
        let event = AlertEvent {
            id: "retry".into(),
            rule_id: "r".into(),
            rule_name: "r".into(),
            metric_type: crate::observability::AlertMetricType::TotalCalls,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "msg".into(),
            subject: None,
        };
        let results = dispatcher
            .dispatch(&event, &[AlertChannel::Webhook, AlertChannel::Slack])
            .await;
        assert_eq!(results.len(), 2);
        assert!(results[0].success, "webhook should succeed after 2 retries");
        assert!(!results[1].success, "config error must not succeed");
        assert_eq!(flaky_attempts.load(Ordering::Acquire), 3);
        assert_eq!(config_attempts.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn dispatch_reports_internal_error_when_sender_task_panics() {
        struct PanicSender;
        #[async_trait]
        impl NotificationSender for PanicSender {
            fn channel_kind(&self) -> AlertChannel {
                AlertChannel::Webhook
            }
            fn name(&self) -> &str {
                "panic-hook"
            }
            async fn send(&self, _: &AlertEvent) -> Result<(), NotificationError> {
                panic!("simulated sender panic");
            }
        }
        let dispatcher = NotificationDispatcher::with_senders(vec![Box::new(PanicSender)]);
        let event = AlertEvent {
            id: "panic".into(),
            rule_id: "r".into(),
            rule_name: "r".into(),
            metric_type: crate::observability::AlertMetricType::TotalCalls,
            metric_value: 1.0,
            threshold: 0.0,
            comparison: "GreaterThan".into(),
            triggered_at: 0,
            resolved_at: None,
            status: crate::observability::AlertStatus::Firing,
            message: "msg".into(),
            subject: None,
        };
        let results = dispatcher.dispatch(&event, &[AlertChannel::Webhook]).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].channel_name, "panic-hook");
        assert!(!results[0].success);
        assert_eq!(results[0].error, Some(NotificationErrorKind::Internal));
    }
}
