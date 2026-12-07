use super::{Delivery, Event, FailureKind};
use crate::windows_local_control as ipc;
use mw_core::{
    config::ModelWardenConfig,
    observability::{ErrorCategory, ErrorReport, ErrorSeverity, ErrorStore},
};
use serde::{Deserialize, Serialize};
use std::{
    io,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    net::windows::named_pipe::NamedPipeServer,
    sync::RwLock,
    task::{JoinHandle, JoinSet},
};
use uuid::Uuid;

const MAX_MESSAGE: usize = 1024;
const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_millis(750);
const CLOCK_SLOP_MS: i64 = 300_000;
const MAX_EVENT_AGE_MS: i64 = 300_000;

#[derive(Clone)]
struct Context {
    id: String,
    name: String,
    identity: ipc::AccountIdentity,
}

impl Context {
    fn new(path: &Path) -> io::Result<Self> {
        let id = ipc::config_path_digest(path)?;
        let identity = ipc::AccountIdentity::current()?;
        let name = identity.endpoint_name("diagnostics", &id)?;
        Ok(Self { id, name, identity })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Notice {
    version: u8,
    config: String,
    id: Uuid,
    timestamp_ms: i64,
    kind: FailureKind,
    #[serde(default, skip_serializing_if = "is_false")]
    fatal: bool,
}

fn is_false(value: &bool) -> bool {
    !value
}

/// The report an event raised inside this process becomes: the same report a
/// received notice becomes (an owner-evaluated MCP call, no wire involved).
pub(super) fn local_report(event: Event) -> ErrorReport {
    Notice {
        version: 1,
        config: String::new(),
        id: event.id,
        timestamp_ms: event.timestamp_ms,
        kind: event.kind,
        fatal: event.fatal,
    }
    .into_report()
}

impl Notice {
    fn from_event(context: &Context, event: Event) -> Self {
        Self {
            version: 1,
            config: context.id.clone(),
            id: event.id,
            timestamp_ms: event.timestamp_ms,
            kind: event.kind,
            fatal: event.fatal,
        }
    }

    fn valid(&self, context: &Context) -> bool {
        let now = mw_core::observability::trace::current_unix_ms();
        self.version == 1
            && self.config == context.id
            && !self.id.is_nil()
            && self.timestamp_ms >= now.saturating_sub(MAX_EVENT_AGE_MS)
            && self.timestamp_ms <= now.saturating_add(CLOCK_SLOP_MS)
    }

    fn into_report(self) -> ErrorReport {
        let (message, fingerprint) = match self.kind {
            FailureKind::LaunchCredentials => (
                "MCP startup failed: launch credentials are unavailable. Check the configured credential sources.",
                "mcp.startup.credentials",
            ),
            FailureKind::WrapperCredentials => (
                "MCP startup failed: wrapper credentials are unavailable. Check the configured wrapper credential source.",
                "mcp.startup.wrapper",
            ),
            FailureKind::ChildSpawn => (
                "MCP startup failed: the child process could not be started. Check its executable and permissions.",
                "mcp.startup.spawn",
            ),
            FailureKind::ChildTimeout => (
                "MCP runtime operation failed: the child did not answer before its deadline.",
                "mcp.runtime.child_timeout",
            ),
            FailureKind::ChildClosed => (
                "MCP runtime operation failed: the child closed its output before answering.",
                "mcp.runtime.child_closed",
            ),
            FailureKind::ChildTransport => (
                "MCP runtime operation failed: communication with the child failed.",
                "mcp.runtime.child_transport",
            ),
            FailureKind::NotificationDelivery => (
                "MCP runtime operation failed: a notification could not be delivered.",
                "mcp.runtime.notification_delivery",
            ),
            FailureKind::ClientRead => (
                "MCP runtime operation failed: client input could not be read.",
                "mcp.runtime.client_read",
            ),
            FailureKind::ClientWrite => (
                "MCP runtime operation failed: the response could not be written to the client.",
                "mcp.runtime.client_write",
            ),
            FailureKind::JudgeUnavailable => (
                "MCP safety pipeline failed: the required judge did not return a verdict.",
                "mcp.pipeline.judge_unavailable",
            ),
            FailureKind::AuditPersistence => (
                "MCP safety pipeline failed: an audit event could not be persisted.",
                "mcp.pipeline.audit_persistence",
            ),
            FailureKind::LogDrainConfiguration => (
                "MCP safety pipeline failed: a log drain is unavailable because its configuration or credential source could not be used.",
                "mcp.pipeline.log_drain_configuration",
            ),
            FailureKind::LogDrainDelivery => (
                "MCP safety pipeline failed: an audit event could not be delivered to a log drain.",
                "mcp.pipeline.log_drain_delivery",
            ),
            FailureKind::PipelineFailure => (
                "MCP safety pipeline failed: an internal operational error occurred.",
                "mcp.pipeline.internal",
            ),
            FailureKind::AllocationEnforcement => (
                "MCP allocation enforcement failed; the tool call was not forwarded.",
                "mcp.runtime.allocation_enforcement",
            ),
        };
        let category = match self.kind {
            FailureKind::LaunchCredentials
            | FailureKind::WrapperCredentials
            | FailureKind::ChildSpawn
            | FailureKind::LogDrainConfiguration => ErrorCategory::ConfigError,
            FailureKind::JudgeUnavailable => ErrorCategory::JudgeFailure,
            FailureKind::ChildTimeout
            | FailureKind::ChildClosed
            | FailureKind::ChildTransport
            | FailureKind::NotificationDelivery => ErrorCategory::UpstreamError,
            FailureKind::ClientRead
            | FailureKind::ClientWrite
            | FailureKind::AuditPersistence
            | FailureKind::LogDrainDelivery
            | FailureKind::PipelineFailure
            | FailureKind::AllocationEnforcement => ErrorCategory::InternalError,
        };
        let mut report = ErrorReport::new(
            category,
            if self.fatal { ErrorSeverity::Fatal } else { ErrorSeverity::Error },
            message.into(),
            String::new(),
        )
        .with_fingerprint(fingerprint)
        .with_metadata(serde_json::json!({
            "component": "mcp_gateway",
            "phase": if matches!(self.kind, FailureKind::LaunchCredentials | FailureKind::WrapperCredentials | FailureKind::ChildSpawn) { "startup" } else { "runtime" }
        }));
        report.id = self.id;
        report.timestamp_ms = self.timestamp_ms;
        report
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    version: u8,
    id: Uuid,
}

async fn receive(
    mut pipe: NamedPipeServer,
    context: Arc<Context>,
    store: Arc<Mutex<ErrorStore>>,
) -> io::Result<()> {
    ipc::validate_client_peer(&pipe, &context.identity)?;
    let bytes = tokio::time::timeout(IO_DEADLINE, ipc::read_frame(&mut pipe, MAX_MESSAGE))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows diagnostics receive deadline",
            )
        })??;
    let notice: Notice =
        serde_json::from_slice(&bytes).map_err(|_| io::Error::other("invalid MCP diagnostic"))?;
    if !notice.valid(&context) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows diagnostic context rejected",
        ));
    }
    let notice_id = notice.id;
    let ack = Ack {
        version: 1,
        id: notice_id,
    };
    let report = notice.into_report();
    if let Ok(mut store) = store.lock() {
        // The notice id is the delivery key a repeated delivery looks up.
        if store.get(notice_id).is_none() {
            store.push_distinct(report);
        }
    } else {
        return Err(io::Error::other("diagnostic store is unavailable"));
    }
    let bytes = serde_json::to_vec(&ack).map_err(|_| io::Error::other("diagnostic ack failed"))?;
    tokio::time::timeout(IO_DEADLINE, ipc::write_frame(&mut pipe, &bytes, 64))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "Windows diagnostics ack deadline")
        })??;
    Ok(())
}

struct Receiver(JoinHandle<()>);

impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) async fn report_event(
    path: &Path,
    event: Event,
    _persistence_allowed: bool,
) -> Delivery {
    let Ok(context) = Context::new(path) else {
        return Delivery::Unavailable;
    };
    let notice = Notice::from_event(&context, event);
    let Ok(bytes) = serde_json::to_vec(&notice) else {
        return Delivery::Unavailable;
    };
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE {
        return Delivery::Unavailable;
    }
    let exchange = async {
        let mut pipe = ipc::connect_client(&context.identity, &context.name).await?;
        ipc::write_frame(&mut pipe, &bytes, MAX_MESSAGE).await?;
        let response = ipc::read_frame(&mut pipe, 64).await?;
        let ack: Ack = serde_json::from_slice(&response)
            .map_err(|_| io::Error::other("invalid Windows diagnostic acknowledgement"))?;
        if ack.version != 1 || ack.id != event.id {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Windows diagnostic acknowledgement identity rejected",
            ));
        }
        Ok::<(), io::Error>(())
    };
    if tokio::time::timeout(IO_DEADLINE, exchange)
        .await
        .is_ok_and(|result| result.is_ok())
    {
        Delivery::Received
    } else {
        // The bounded reporter will emit an honest stderr status. Windows
        // persistent queue parity is intentionally not claimed by this path.
        Delivery::Unavailable
    }
}

pub(crate) fn attach(
    router: axum::Router,
    path: Option<&Path>,
    store: Arc<Mutex<ErrorStore>>,
    _config: Arc<RwLock<ModelWardenConfig>>,
) -> axum::Router {
    let Some(path) = path else { return router };
    let Ok(context) = Context::new(path) else {
        return router;
    };
    let _lease = match context
        .identity
        .acquire_endpoint_lease("diagnostics", &context.id)
    {
        Ok(lease) => lease,
        Err(_) => {
            if let Ok(mut store) = store.lock() {
                store.push(
                    ErrorReport::new(
                        ErrorCategory::InternalError,
                        ErrorSeverity::Error,
                        "The local MCP startup-error receiver is already owned by another process. Gateway startup errors remain on stderr.".into(),
                        String::new(),
                    )
                    .with_fingerprint("mcp.diagnostics.receiver"),
                );
            }
            return router;
        }
    };
    let first = match ipc::create_server(&context.identity, &context.name, true) {
        Ok(pipe) => pipe,
        Err(_) => {
            if let Ok(mut store) = store.lock() {
                store.push(
                    ErrorReport::new(
                        ErrorCategory::InternalError,
                        ErrorSeverity::Error,
                        "The local MCP startup-error receiver could not claim its protected Windows endpoint. Gateway startup errors remain on stderr.".into(),
                        String::new(),
                    )
                    .with_fingerprint("mcp.diagnostics.receiver"),
                );
            }
            return router;
        }
    };
    let context = Arc::new(context);
    let task = tokio::spawn(async move {
        let _lease = _lease;
        let mut next = Some(first);
        let mut clients = JoinSet::new();
        loop {
            if clients.len() >= MAX_CLIENTS {
                let _ = clients.join_next().await;
                continue;
            }
            let server = match next.take() {
                Some(server) => server,
                None => match ipc::create_server(&context.identity, &context.name, false) {
                    Ok(server) => server,
                    Err(_) => {
                        if let Ok(mut store) = store.lock() {
                            store.push(
                                ErrorReport::new(
                                    ErrorCategory::InternalError,
                                    ErrorSeverity::Error,
                                    "The local MCP startup-error receiver stopped after a Windows pipe failure. Restart the proxy to resume local delivery.".into(),
                                    String::new(),
                                )
                                .with_fingerprint("mcp.diagnostics.receiver"),
                            );
                        }
                        break;
                    }
                },
            };
            tokio::select! {
                connected = server.connect() => {
                    if connected.is_err() {
                        break;
                    }
                    let context = context.clone();
                    let store = store.clone();
                    clients.spawn(async move {
                        let _ = tokio::time::timeout(IO_DEADLINE, receive(server, context, store)).await;
                    });
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notice_rejects_other_config_and_stale_events() {
        let context = Context {
            id: "a".repeat(64),
            name: "unused".into(),
            identity: ipc::AccountIdentity::current().expect("Windows test account SID"),
        };
        let now = mw_core::observability::trace::current_unix_ms();
        let mut notice = Notice {
            version: 1,
            config: context.id.clone(),
            id: Uuid::new_v4(),
            timestamp_ms: now,
            kind: FailureKind::ChildTimeout,
            fatal: false,
        };
        assert!(notice.valid(&context));
        notice.config = "b".repeat(64);
        assert!(!notice.valid(&context));
        notice.config.clone_from(&context.id);
        notice.timestamp_ms = now.saturating_sub(MAX_EVENT_AGE_MS + 1);
        assert!(!notice.valid(&context));
    }

    #[test]
    fn received_report_has_fixed_safe_message_and_identity() {
        let id = Uuid::new_v4();
        let report = Notice {
            version: 1,
            config: "a".repeat(64),
            id,
            timestamp_ms: 42,
            kind: FailureKind::ChildSpawn,
            fatal: false,
        }
        .into_report();
        assert!(
            report
                .message
                .contains("child process could not be started")
        );
        assert_eq!(report.id, id);
        assert_eq!(report.timestamp_ms, 42);
        assert!(report.message.len() < 1024);
    }
}
