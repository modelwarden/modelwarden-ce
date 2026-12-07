use clap::{Parser, Subcommand};

/// Public CLI parser for wrapper operations.
#[derive(Debug, Parser)]
#[command(name = "mw-wrapper")]
#[command(about = "ModelWarden local/remote wrapper")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Wrapper CLI subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Register and start a remote wrapper session.
    Start {
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        wrapper_id: String,
        #[arg(long)]
        token: String,
    },
    /// Return wrapper readiness.
    Status,
    /// Return safe public wrapper configuration.
    Config,
}
