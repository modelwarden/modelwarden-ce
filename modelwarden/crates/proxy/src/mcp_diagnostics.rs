//! Bounded reporting from standalone MCP processes to the owning dashboard.
//! The wire carries fixed failure categories, never launch values or errors.
use std::path::Path;

#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    LaunchCredentials,
    WrapperCredentials,
    ChildSpawn,
    ChildTimeout,
    ChildClosed,
    ChildTransport,
    NotificationDelivery,
    ClientRead,
    ClientWrite,
    JudgeUnavailable,
    AuditPersistence,
    LogDrainConfiguration,
    LogDrainDelivery,
    PipelineFailure,
    AllocationEnforcement,
}

/// Identity and time belong to the failure, not to a delayed delivery attempt.
#[derive(Clone, Copy)]
struct Event {
    kind: FailureKind,
    id: uuid::Uuid,
    timestamp_ms: i64,
    fatal: bool,
}

impl Event {
    fn new(kind: FailureKind) -> Self {
        Self {
            kind,
            id: uuid::Uuid::new_v4(),
            timestamp_ms: mw_core::observability::trace::current_unix_ms(),
            fatal: false,
        }
    }
}

pub enum Delivery {
    Received,
    Queued,
    Unavailable,
}

impl Delivery {
    pub fn description(&self) -> &'static str {
        match self {
            Self::Received => "MCP failure recorded in dashboard Errors.",
            Self::Queued => "MCP failure queued for an eligible dashboard; delivery is pending.",
            Self::Unavailable => {
                "Dashboard error delivery was not confirmed; MCP failure remains on stderr."
            }
        }
    }
}

pub async fn report(path: &Path, kind: FailureKind, persistence_allowed: bool) -> Delivery {
    dispatch(path, Event::new(kind), persistence_allowed).await
}

async fn dispatch(path: &Path, event: Event, persistence_allowed: bool) -> Delivery {
    #[cfg(unix)]
    return unix::report_event(path, event, persistence_allowed).await;
    #[cfg(windows)]
    return windows::report_event(path, event, persistence_allowed).await;
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, event, persistence_allowed);
        Delivery::Unavailable
    }
}

pub(crate) fn attach(
    router: axum::Router,
    path: Option<&Path>,
    store: std::sync::Arc<std::sync::Mutex<mw_core::observability::ErrorStore>>,
    config: std::sync::Arc<tokio::sync::RwLock<mw_core::config::ModelWardenConfig>>,
) -> axum::Router {
    #[cfg(unix)]
    return unix::attach(router, path, store, config);
    #[cfg(windows)]
    return windows::attach(router, path, store, config);
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (path, store, config);
        router
    }
}

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

mod reporter;
pub(crate) use reporter::Reporter;
mod pipeline_reports;

/// An owner-evaluated MCP call projects its pipeline's reports into the fixed
/// MCP vocabulary a separate gateway submits, and only those, so the dashboard
/// reads one vocabulary whichever process evaluated the call (2026-10-15: the
/// daemon now evaluates allocation-free gateway calls too).
pub(crate) fn record_owner_pipeline_reports(
    reports: &[mw_core::observability::ErrorReport],
    store: &std::sync::Mutex<mw_core::observability::ErrorStore>,
) {
    let mut store = store
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for report in reports {
        let Some(event) = pipeline_reports::event(report) else {
            continue;
        };
        #[cfg(unix)]
        let projected = unix::local_report(event);
        #[cfg(windows)]
        let projected = windows::local_report(event);
        if store.get(projected.id).is_none() {
            store.push(projected);
        }
    }
}
