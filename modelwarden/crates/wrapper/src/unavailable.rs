//! Fail closed without falling back to local inspection or remote registration.
use crate::{EnvVarsResponse, JudgeToolResponse, WrapperAccessError, WrapperClient};

#[derive(Debug)]
pub struct UnavailableWrapper;

fn unavailable<T>() -> Result<T, WrapperAccessError> {
    Err(WrapperAccessError::Transport(
        "Remote wrapper credentials are unavailable.".into(),
    ))
}

#[async_trait::async_trait]
impl WrapperClient for UnavailableWrapper {
    /// It stands in for a remote wrapper that could not be configured, so its
    /// paths are the peer's, never the proxy's.
    fn is_remote(&self) -> bool {
        true
    }

    async fn read_file(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        unavailable()
    }
    async fn list_directory(&self, _path: &str) -> Result<JudgeToolResponse, WrapperAccessError> {
        unavailable()
    }
    async fn get_workspace_listing(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        unavailable()
    }
    async fn get_git_status(&self) -> Result<JudgeToolResponse, WrapperAccessError> {
        unavailable()
    }
    async fn get_env_vars(&self) -> Result<EnvVarsResponse, WrapperAccessError> {
        unavailable()
    }
}
