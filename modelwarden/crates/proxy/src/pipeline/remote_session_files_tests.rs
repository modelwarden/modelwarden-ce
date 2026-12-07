//! Remote-root r2, R5: session-file notes and records read this machine's
//! disk, so a remote wrapper's evaluation never uses them.

use std::sync::Arc;

use mw_core::config::{ModelWardenConfig, WrapperMode};

use super::SafetyPipeline;

#[test]
fn session_files_are_used_in_loopback_mode_only() {
    let mut config = ModelWardenConfig::default_valid();
    let mut pipeline = SafetyPipeline::with_config(4, &config);
    pipeline.session_files = Some(Arc::new(crate::session_files::SessionFiles::default()));
    assert!(pipeline.session_files_for(&config).is_some());
    config.wrapper_runtime.mode = WrapperMode::Remote;
    assert!(pipeline.session_files_for(&config).is_none());
}
