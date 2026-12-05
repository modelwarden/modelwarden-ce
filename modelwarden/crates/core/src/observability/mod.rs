pub mod alerting;
pub mod error_monitoring;
pub mod event_severity;
pub mod heatmap;
pub mod reasoning_effort;
pub mod request_traffic;
pub mod store;

pub use alerting::{
    AlertChannel, AlertEvent, AlertMetricType, AlertRule, AlertStatus, AlertStore,
    ComparisonOperator, default_alert_rules,
};
pub use error_monitoring::{
    ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore, GroupedErrorView,
};
pub use reasoning_effort::ReasoningEffortResolution;
pub use request_traffic::{RequestTrafficSnapshot, RoutedRequest};
pub use store::{
    ModelVolumeRow, ObservabilityDimensionKey, ObservabilityMetricBucket,
    ObservabilityMetricSnapshot, ObservabilityStore, ProviderVolumeRow, TokenUsage,
    ToolLatencyWindow, ToolVolumeRow, UsagePurpose,
};

/// Wall-clock milliseconds shared by the baseline metric and error stores.
pub fn current_unix_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis().min(i64::MAX as u128) as i64)
        .unwrap_or(0)
}
