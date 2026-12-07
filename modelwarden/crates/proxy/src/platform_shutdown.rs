//! Platform-neutral shutdown notification for proxy and MCP runtimes.
//!
//! This module only covers process-console signals. Authenticated same-user
//! background-control transports are separate platform services and may call
//! the same graceful-drain path once implemented.

use std::io;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShutdownReason {
    Interrupt,
    Terminate,
    ConsoleClose,
    ConsoleBreak,
    ConsoleLogoff,
    ConsoleShutdown,
}

impl ShutdownReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "interrupt",
            Self::Terminate => "terminate",
            Self::ConsoleClose => "console_close",
            Self::ConsoleBreak => "console_break",
            Self::ConsoleLogoff => "console_logoff",
            Self::ConsoleShutdown => "console_shutdown",
        }
    }
}

impl std::fmt::Display for ShutdownReason {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(unix)]
pub async fn wait_for_shutdown() -> io::Result<ShutdownReason> {
    use tokio::signal::unix::{SignalKind, signal};

    let mut terminate = signal(SignalKind::terminate())?;
    tokio::select! {
        result = tokio::signal::ctrl_c() => {
            result?;
            Ok(ShutdownReason::Interrupt)
        }
        value = terminate.recv() => value
            .map(|()| ShutdownReason::Terminate)
            .ok_or_else(|| io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "SIGTERM stream closed before shutdown",
            )),
    }
}

#[cfg(windows)]
pub async fn wait_for_shutdown() -> io::Result<ShutdownReason> {
    use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};

    let mut interrupt = ctrl_c()?;
    let mut close = ctrl_close()?;
    let mut break_signal = ctrl_break()?;
    let mut logoff = ctrl_logoff()?;
    let mut shutdown = ctrl_shutdown()?;

    tokio::select! {
        value = interrupt.recv() => received(value, ShutdownReason::Interrupt, "CTRL_C"),
        value = close.recv() => received(value, ShutdownReason::ConsoleClose, "CTRL_CLOSE"),
        value = break_signal.recv() => {
            received(value, ShutdownReason::ConsoleBreak, "CTRL_BREAK")
        }
        value = logoff.recv() => received(value, ShutdownReason::ConsoleLogoff, "CTRL_LOGOFF"),
        value = shutdown.recv() => {
            received(value, ShutdownReason::ConsoleShutdown, "CTRL_SHUTDOWN")
        }
    }
}

#[cfg(windows)]
fn received(
    value: Option<()>,
    reason: ShutdownReason,
    signal_name: &'static str,
) -> io::Result<ShutdownReason> {
    value.map(|()| reason).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            format!("{signal_name} stream closed before shutdown"),
        )
    })
}

#[cfg(not(any(unix, windows)))]
pub async fn wait_for_shutdown() -> io::Result<ShutdownReason> {
    tokio::signal::ctrl_c().await?;
    Ok(ShutdownReason::Interrupt)
}

#[cfg(test)]
mod tests {
    use super::ShutdownReason;

    #[test]
    fn shutdown_reason_labels_are_stable_and_distinct() {
        let cases = [
            (ShutdownReason::Interrupt, "interrupt"),
            (ShutdownReason::Terminate, "terminate"),
            (ShutdownReason::ConsoleClose, "console_close"),
            (ShutdownReason::ConsoleBreak, "console_break"),
            (ShutdownReason::ConsoleLogoff, "console_logoff"),
            (ShutdownReason::ConsoleShutdown, "console_shutdown"),
        ];
        for (reason, expected) in cases {
            assert_eq!(reason.as_str(), expected);
            assert_eq!(reason.to_string(), expected);
        }
    }
}
