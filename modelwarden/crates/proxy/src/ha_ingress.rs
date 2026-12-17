//! Community Edition fail-closed boundary for `mw-proxy ha`.
//!
//! Multi-proxy HA failover, load balancing (`mw-proxy ha`), and peer sync
//! require a unique paid Professional or Enterprise license on each proxy node
//! (`N` proxies = `N` unique paid licenses). Community Edition refuses `ha`
//! subcommands cleanly with a non-zero exit code.

use std::path::{Path, PathBuf};

/// Exact refusal notice printed by Community Edition when `mw-proxy ha` is invoked.
pub const HA_LICENSE_REQUIRED_MESSAGE: &str = "Multi-proxy HA failover, load balancing, and peer sync require a unique paid Professional or Enterprise license on each proxy (https://modelwarden.ai/pricing).";

/// CLI subcommand action for `mw-proxy ha <serve|check> --config <path>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HaAction {
    Serve { config: PathBuf },
    Check { config: PathBuf },
}

impl HaAction {
    pub fn config_path(&self) -> &Path {
        match self {
            Self::Serve { config } | Self::Check { config } => config.as_path(),
        }
    }
}

/// Fail closed in Community Edition for all `mw-proxy ha` invocations.
pub async fn run(_action: &HaAction) -> Result<(), String> {
    Err(HA_LICENSE_REQUIRED_MESSAGE.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ha_run_fails_closed_with_pro_plus_license_notice() {
        for action in [
            HaAction::Check {
                config: PathBuf::from("/tmp/ha.json"),
            },
            HaAction::Serve {
                config: PathBuf::from("/tmp/ha.json"),
            },
        ] {
            let err = run(&action)
                .await
                .expect_err("CE must refuse mw-proxy ha actions");
            assert_eq!(err, HA_LICENSE_REQUIRED_MESSAGE);
            assert_eq!(action.config_path(), Path::new("/tmp/ha.json"));
        }
    }
}
