use clap::{Parser, Subcommand};

/// Public CLI parser for wrapper operations.
#[derive(Debug, Parser)]
#[command(name = "mw-wrapper")]
#[command(about = "ModelWarden Free local wrapper")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Wrapper CLI subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Return wrapper readiness.
    Status,
    /// Return safe public wrapper configuration.
    Config,
}
