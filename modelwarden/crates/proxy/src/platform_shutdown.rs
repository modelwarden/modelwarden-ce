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

#[cfg(not(unix))]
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
