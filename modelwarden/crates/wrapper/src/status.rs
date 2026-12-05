use crate::file_inspect::{LoopbackWrapper, WrapperAccessError, WrapperConfig};

/// Minimal wrapper status exposed to callers without leaking contents or secrets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WrapperStatus {
    Ready,
    NotConnected,
}

impl LoopbackWrapper {
    pub async fn status(&self) -> Result<WrapperStatus, WrapperAccessError> {
        Ok(WrapperStatus::Ready)
    }

    pub async fn config(&self) -> Result<WrapperConfig, WrapperAccessError> {
        Ok(self.public_config())
    }
}
