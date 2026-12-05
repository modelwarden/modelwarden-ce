//! mw-wrapper: local wrapper for judge file inspection and
//! status/config CLI.

pub mod file_inspect;
pub mod lexical;
pub mod proxy;
pub mod status;
pub mod tls;

pub use file_inspect::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, LoopbackWrapper,
    WrapperAccessError, WrapperClient, WrapperConfig, blocked_prefix_match,
    blocked_prefix_match_async, default_blocked_prefixes,
};
pub use proxy::{Cli, Command};
pub use status::WrapperStatus;
