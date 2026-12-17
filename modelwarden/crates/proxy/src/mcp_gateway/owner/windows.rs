use super::{OwnerReply, OwnerRequest, evaluate_with_deadline};
use crate::{server::AppState, windows_local_control as ipc};
use mw_core::observability::{ErrorCategory, ErrorReport, ErrorSeverity};
use std::{io, path::Path, sync::Arc, time::Duration};
use tokio::{
    io::AsyncWriteExt,
    net::windows::named_pipe::NamedPipeServer,
    task::{JoinHandle, JoinSet},
};

const MAX_REQUEST_BYTES: usize = 10 * 1024 * 1024;
const MAX_CLIENTS: usize = 8;
const IO_DEADLINE: Duration = Duration::from_secs(2);

struct Context {
    id: String,
    name: String,
    identity: ipc::AccountIdentity,
}

impl Context {
    fn new(path: &Path) -> io::Result<Self> {
        let id = ipc::config_path_digest(path)?;
        let identity = ipc::AccountIdentity::current()?;
        let name = identity.endpoint_name("owner", &id)?;
        Ok(Self { id, name, identity })
    }
}

fn record_failure(state: &AppState, message: &'static str) {
    if let Ok(mut errors) = state.error_store.lock() {
        errors.push(
            ErrorReport::new(
                ErrorCategory::InternalError,
                ErrorSeverity::Error,
                message.into(),
                String::new(),
            )
            .with_fingerprint("mcp.allocation_owner.listener"),
        );
    }
}

fn serialize_bounded(value: &impl serde::Serialize, limit: usize) -> io::Result<Vec<u8>> {
    struct Bounded {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl io::Write for Bounded {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if self
                .bytes
                .len()
                .checked_add(bytes.len())
                .is_none_or(|length| length > self.limit)
            {
                return Err(io::Error::other(
                    "Windows MCP owner message exceeds its limit",
                ));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = Bounded {
        bytes: Vec::with_capacity(limit.min(4096)),
        limit,
    };
    serde_json::to_writer(&mut output, value)
        .map_err(|_| io::Error::other("invalid or oversized Windows MCP owner message"))?;
    Ok(output.bytes)
}

async fn receive(
    mut pipe: NamedPipeServer,
    context: Arc<Context>,
    state: AppState,
) -> io::Result<()> {
    ipc::validate_client_peer(&pipe, &context.identity)?;
    let bytes = tokio::time::timeout(IO_DEADLINE, ipc::read_frame(&mut pipe, MAX_REQUEST_BYTES))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "Windows MCP owner receive deadline",
            )
        })??;
    let request: OwnerRequest = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::other("invalid MCP owner request"))?;
    if !request.valid_context(&context.id) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Windows MCP owner request context rejected",
        ));
    }
    let eval_deadline = super::evaluation_deadline(&state).await;
    let eval_deadline_at = tokio::time::Instant::now() + eval_deadline;
    let reply = tokio::time::timeout_at(
        eval_deadline_at,
        evaluate_with_deadline(&state, request, Some(eval_deadline_at)),
    )
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows MCP owner evaluation deadline",
        )
    })?;
    let reply_limit = reply.max_wire_bytes();
    let bytes = serialize_bounded(&reply, reply_limit)?;
    tokio::time::timeout(
        IO_DEADLINE,
        ipc::write_frame(&mut pipe, &bytes, reply_limit),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "Windows MCP owner write deadline"))??;
    pipe.shutdown().await
}

struct Receiver(JoinHandle<()>);

impl Drop for Receiver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(super) fn attach(router: axum::Router, state: AppState) -> axum::Router {
    let required = super::owner_required(&state);
    let Some(config_path) = state.config_file_path.as_deref() else {
        if required {
            super::record_listener_failure(
                &state,
                "The local MCP allocation owner could not start. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
        }
        return router;
    };
    let context = match Context::new(config_path) {
        Ok(context) => context,
        Err(_) => {
            super::record_listener_failure(
                &state,
                "The local MCP allocation owner could not establish its Windows account identity. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
            return router;
        }
    };
    let lease = match context
        .identity
        .acquire_endpoint_lease("owner", &context.id)
    {
        Ok(lease) => lease,
        Err(_) => {
            super::record_listener_failure(
                &state,
                "The local MCP allocation owner endpoint is already occupied or could not be protected. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
            return router;
        }
    };
    let first = match ipc::create_server(&context.identity, &context.name, true) {
        Ok(server) => server,
        Err(_) => {
            super::record_listener_failure(
                &state,
                "The local MCP allocation owner endpoint could not claim its first protected Windows pipe instance. Standalone gateways with allocation enforcement enabled will fail closed.",
            );
            return router;
        }
    };
    let context = Arc::new(context);
    let task = tokio::spawn(async move {
        let _lease = lease;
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
                        record_failure(
                            &state,
                            "The local MCP allocation owner could not create another protected Windows pipe instance.",
                        );
                        break;
                    }
                },
            };
            tokio::select! {
                connected = server.connect() => {
                    match connected {
                        Ok(()) => {
                            let context = context.clone();
                            let state = state.clone();
                            clients.spawn(receive(server, context, state));
                        }
                        Err(_) => {
                            record_failure(&state, "The local MCP allocation owner stopped after a Windows pipe failure.");
                            break;
                        }
                    }
                }
                _ = clients.join_next(), if !clients.is_empty() => {}
            }
        }
        clients.abort_all();
        while clients.join_next().await.is_some() {}
    });
    router.layer(axum::Extension(Arc::new(Receiver(task))))
}

/// `wait_for_absent` must be false only when the caller accepts `NotFound` as
/// an offline fallback. Retrying a definitely absent owner would then only
/// delay that fallback, and a request deadline shorter than the connect retry
/// window would turn it into `TimedOut`, which the caller treats as an
/// uncertain owner and fails closed.
pub(super) async fn exchange(
    path: &Path,
    mut request: OwnerRequest,
    deadline: Duration,
    contacted: &mut bool,
    wait_for_absent: bool,
) -> io::Result<OwnerReply> {
    let id = ipc::config_path_digest(path)?;
    let identity = ipc::AccountIdentity::current()?;
    let name = identity.endpoint_name("owner", &id)?;
    request.context.clone_from(&id);
    let expected = request.id;
    tokio::time::timeout(deadline, async {
        let mut pipe = ipc::connect_client_waiting(&identity, &name, wait_for_absent).await?;
        let bytes = serialize_bounded(&request, MAX_REQUEST_BYTES)?;
        ipc::write_frame(&mut pipe, &bytes, MAX_REQUEST_BYTES).await?;
        *contacted = true;
        let bytes = ipc::read_frame(&mut pipe, request.max_reply_bytes()).await?;
        let reply: OwnerReply = serde_json::from_slice(&bytes)
            .map_err(|_| io::Error::other("invalid MCP owner reply"))?;
        if reply.id() != expected {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Windows MCP owner reply identity rejected",
            ));
        }
        Ok(reply)
    })
    .await
    .map_err(|_| {
        io::Error::new(
            io::ErrorKind::TimedOut,
            "Windows MCP owner exchange deadline",
        )
    })?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_context_rejects_wrong_config_digest_and_invalid_identity() {
        let mut request = OwnerRequest {
            version: 1,
            context: "a".repeat(64),
            id: uuid::Uuid::new_v4(),
            session: uuid::Uuid::new_v4(),
            call_index: 1,
            config_revision: "b".repeat(64),
            server: "mcp".into(),
            server_digest: "c".repeat(64),
            tool: "read".into(),
            arguments: serde_json::Value::Null,
            action: super::super::OwnerAction::Evaluate,
            poison_flag_reason: None,
            schema_drift_ask_reason: None,
            audit_event: None,
            client_cwd: None,
            post_tool_result: None,
        };
        assert!(request.valid_context(&"a".repeat(64)));
        assert!(!request.valid_context(&"d".repeat(64)));
        request.session = uuid::Uuid::nil();
        assert!(!request.valid_context(&"a".repeat(64)));
    }

    fn absent_owner_request() -> OwnerRequest {
        OwnerRequest {
            version: 1,
            context: String::new(),
            id: uuid::Uuid::new_v4(),
            session: uuid::Uuid::new_v4(),
            call_index: 1,
            config_revision: "b".repeat(64),
            server: "mcp".into(),
            server_digest: "c".repeat(64),
            tool: "read".into(),
            arguments: serde_json::Value::Null,
            action: super::super::OwnerAction::Evaluate,
            poison_flag_reason: None,
            schema_drift_ask_reason: None,
            audit_event: None,
            client_cwd: None,
            post_tool_result: None,
        }
    }

    #[tokio::test]
    async fn absent_owner_is_not_found_under_short_deadline_only_when_fallback_is_allowed() {
        let directory = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let config = directory.path().join("config.json");
        std::fs::write(&config, "{}").unwrap();
        // No owner listens for this private config. A deadline shorter than
        // the shared connect retry window must still report definite absence.
        let mut contacted = false;
        let error = exchange(
            &config,
            absent_owner_request(),
            Duration::from_millis(500),
            &mut contacted,
            false,
        )
        .await
        .expect_err("no owner endpoint exists");
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!contacted);
        // Required or already-bound callers keep waiting for the owner and
        // receive a non-fallback error kind, so they still fail closed.
        let error = exchange(
            &config,
            absent_owner_request(),
            Duration::from_millis(200),
            &mut contacted,
            true,
        )
        .await
        .expect_err("no owner endpoint exists");
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        assert!(!contacted);
    }
}
