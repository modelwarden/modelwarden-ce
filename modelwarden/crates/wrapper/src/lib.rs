//! mw-wrapper: local wrapper for judge file inspection and
//! status/config CLI.

mod delegation_read;
pub use delegation_read::delegation_read_allowed;
pub mod file_inspect;
pub mod lexical;
pub mod proxy;
pub mod status;
pub mod tls;
mod unavailable;
pub use unavailable::UnavailableWrapper;

pub use file_inspect::{
    EnvVarsResponse, FileReadBounds, JudgeToolRequest, JudgeToolResponse, LoopbackWrapper,
    MAX_REMOTE_FILE_BYTES, MAX_REMOTE_FILE_LINES, WrapperAccessError, WrapperClient, WrapperConfig,
    blocked_prefix_match, blocked_prefix_match_async, default_blocked_prefixes, open_pinned,
    read_opened_directory_names, read_opened_file_bounded, read_opened_file_whole,
};
pub use proxy::{Cli, Command};
pub use status::WrapperStatus;
