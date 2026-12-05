//! I042.3: optional scheduled re-import of the models.dev catalog, off by
//! default (`proxy.models_dev_refresh_hours` = 0). Each check reads the setting
//! from the live config, so a change applies without a restart, and imports
//! only once the loaded catalog is older than the interval, through the manual
//! import's own path (`handlers::admin::run_scheduled_models_dev_import`).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tokio::time::MissedTickBehavior;

use crate::handlers::admin::{ScheduledImport, run_scheduled_models_dev_import};

/// How often the timer checks whether a refresh is due. The interval itself is
/// at least 6 hours, so a 10-minute check keeps the delay small and each check
/// costs a lock read.
const CHECK_SECS: u64 = 600;

pub struct ModelsDevRefresh {
    config: Arc<RwLock<mw_core::config::ModelWardenConfig>>,
    config_file_path: Option<PathBuf>,
    logger: Arc<mw_core::ComponentLogger>,
}

impl ModelsDevRefresh {
    pub fn new(
        config: Arc<RwLock<mw_core::config::ModelWardenConfig>>,
        config_file_path: Option<PathBuf>,
        logger: Arc<mw_core::ComponentLogger>,
    ) -> Self {
        Self {
            config,
            config_file_path,
            logger,
        }
    }

    pub async fn run(&self) {
        let mut interval = tokio::time::interval(Duration::from_secs(CHECK_SECS));
        interval.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            interval.tick().await;
            let refresh_hours = self.config.read().await.proxy.models_dev_refresh_hours;
            match run_scheduled_models_dev_import(
                refresh_hours,
                self.config_file_path.as_deref(),
                &self.logger,
                mw_core::models_dev::import,
            )
            .await
            {
                ScheduledImport::Imported => {
                    tracing::info!(refresh_hours, "models.dev catalog refreshed on schedule");
                }
                // The import path has already recorded the failure (Errors page).
                ScheduledImport::Failed => tracing::warn!(
                    refresh_hours,
                    "scheduled models.dev refresh failed; the next check retries"
                ),
                ScheduledImport::Busy => {
                    tracing::debug!("scheduled models.dev refresh skipped: an import is running");
                }
                ScheduledImport::Off | ScheduledImport::NotDue | ScheduledImport::NoConfigPath => {}
            }
        }
    }
}
