//! Bounded local recording health, separate from verification of historical
//! chain bytes. No event contents or error/provider text enter this projection.
use std::{
    collections::VecDeque,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};

#[derive(Clone, Default, serde::Serialize)]
pub struct AuditRecordingHealth {
    pub write_failed: bool,
    pub failed_writes: u64,
    pub last_failure_at: Option<i64>,
    pub last_success_at: Option<i64>,
}

type Registry = VecDeque<(PathBuf, AuditRecordingHealth)>;
static HEALTH: OnceLock<Mutex<Registry>> = OnceLock::new();

fn key(directory: &Path) -> PathBuf {
    directory.canonicalize().unwrap_or_else(|_| {
        if directory.is_absolute() {
            directory.to_owned()
        } else {
            std::env::current_dir().unwrap_or_default().join(directory)
        }
    })
}

pub fn record(directory: &Path, failed: bool) {
    let key = key(directory);
    let Ok(mut registry) = HEALTH.get_or_init(|| Mutex::new(VecDeque::new())).lock() else {
        return;
    };
    let position = registry.iter().position(|(path, _)| path == &key);
    let mut health = position
        .and_then(|index| registry.remove(index))
        .map(|(_, health)| health)
        .unwrap_or_default();
    health.write_failed = failed;
    if failed {
        health.failed_writes = health.failed_writes.saturating_add(1);
        health.last_failure_at = Some(chrono::Utc::now().timestamp());
    } else {
        health.last_success_at = Some(chrono::Utc::now().timestamp());
    }
    if registry.len() >= 128 {
        registry.pop_front();
    }
    registry.push_back((key, health));
}

pub fn snapshot(directory: &Path) -> AuditRecordingHealth {
    let key = key(directory);
    HEALTH
        .get_or_init(|| Mutex::new(VecDeque::new()))
        .lock()
        .ok()
        .and_then(|registry| {
            registry
                .iter()
                .find(|(path, _)| path == &key)
                .map(|(_, health)| health.clone())
        })
        .unwrap_or_default()
}
