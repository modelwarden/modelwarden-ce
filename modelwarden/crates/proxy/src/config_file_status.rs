//! What the config-file watcher last did with the saved file (row 26).
//!
//! The Settings and Routing GETs answer the file's own values, which can differ
//! from what the proxy enforces after a refused hand edit. The watcher publishes
//! the two facts needed to tell them apart — the hash it last applied and the
//! last rejection — and [`report`] turns them into the fields a page shows. A
//! GET that had no saved file to read reports through
//! [`report_without_saved_file`] instead: the values it shows are exactly what
//! the proxy runs. It holds no file path, no configuration value and no file
//! text: only hashes, fixed codes and fixed sentences.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The proxy's snapshot of the watcher's decisions.
///
/// The watcher is the only writer, and it writes only after it has finished
/// deciding one candidate, so the record never describes a file it has not
/// judged. It sits behind `Arc<Mutex<…>>`; nothing else may be held across the
/// lock (no I/O, no logging, no config publication).
#[derive(Debug, Default)]
pub struct ConfigFileStatus {
    /// Set once the watcher's baseline pass has completed.
    pub watcher_running: bool,
    /// The hash of the bytes the proxy last applied.
    applied_hash: Option<String>,
    /// The last candidate that was refused, when it has not been superseded.
    rejection: Option<Rejection>,
}

/// One refused candidate: its content hash, the fixed reason code, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// The refused file's hash, from [`content_hash`].
    pub content_hash: String,
    /// One of [`REJECTION_CODES`].
    pub code: &'static str,
    /// When the refusal was recorded (Unix milliseconds).
    pub at_ms: i64,
}

/// The fixed reason codes a rejection may carry. Anything else reports the
/// fixed fallback sentence.
#[cfg_attr(not(test), allow(dead_code))]
pub const REJECTION_CODES: &[&str] = &[
    "no_baseline",
    "validation_failed",
    "audit_chain_key_mismatch",
    "pending_content_changed",
    "write_failed",
    "apply_failed",
];

pub type SharedConfigFileStatus = Arc<Mutex<ConfigFileStatus>>;

impl ConfigFileStatus {
    pub fn new() -> Self {
        Self::default()
    }

    /// Unix milliseconds, the clock a rejection time is recorded on.
    pub fn now_ms() -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or(Duration::ZERO)
            .as_millis() as i64
    }

    /// The watcher's baseline pass completed.
    pub fn set_watcher_running(&mut self, running: bool) {
        self.watcher_running = running;
    }

    /// The bytes with this hash are the configuration the proxy applied. A
    /// later success always clears an earlier rejection (C1/C4).
    pub fn publish_applied(&mut self, content_hash: String) {
        self.applied_hash = Some(content_hash);
        self.rejection = None;
    }

    /// Record a refusal for the candidate with this hash. A rejection for bytes
    /// that are already applied is stale and is ignored (C1).
    pub fn publish_rejection(&mut self, content_hash: String, code: &'static str, at_ms: i64) {
        if self.applied_hash.as_deref() == Some(content_hash.as_str()) {
            return;
        }
        self.rejection = Some(Rejection {
            content_hash,
            code,
            at_ms,
        });
    }
}

/// The hash the watcher and this module both use: lowercase SHA-256 hex.
#[cfg_attr(not(test), allow(dead_code))]
pub fn content_hash(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

/// The fixed sentence for one rejection code, or the one fallback sentence for
/// a code this build does not know. Never the code string, a path or an
/// error text.
#[cfg_attr(not(test), allow(dead_code))]
pub fn rejection_message(code: &str) -> &'static str {
    match code {
        "no_baseline" => {
            "The saved configuration file was not applied (the proxy has no admitted configuration to compare it with). The proxy is running the last applied configuration."
        }
        "validation_failed" => {
            "The saved configuration file was not applied (it failed validation). The proxy is running the last applied configuration."
        }
        "audit_chain_key_mismatch" => {
            "The saved configuration file was not applied (its audit signing key does not match the existing chain). The proxy is running the last applied configuration."
        }
        "pending_content_changed" => {
            "The saved configuration file was not applied (it changed while it was being published). Reload the saved configuration and try again. The proxy is running the last applied configuration."
        }
        "write_failed" => {
            "The saved configuration file was not applied (it could not be written). The proxy is running the last applied configuration."
        }
        "apply_failed" => {
            "The saved configuration file was not applied (it could not be applied to the running proxy). The proxy is running the last applied configuration."
        }
        _ => {
            "The saved configuration file was not applied. The proxy is running the last applied configuration."
        }
    }
}

/// The fixed sentence for one apply state.
#[cfg_attr(not(test), allow(dead_code))]
fn apply_note(state: &str) -> &'static str {
    match state {
        "applied" => "The saved file is the configuration the proxy last applied.",
        "refused" => {
            "The saved file was refused, so this page shows values the proxy is not running."
        }
        "pending" => {
            "The proxy has not applied this saved file yet; it is waiting for the watcher to finish."
        }
        _ => {
            "The proxy's file watcher is off or has not started, so this page cannot confirm whether the saved file is the running configuration."
        }
    }
}

/// The fields the two configuration GETs add to their bodies.
///
/// `values_source` says whether the rows came from the saved file or from the
/// running configuration (when there is no saved file), and the state says
/// whether that saved file is what the proxy runs. No hash, path or value is
/// serialized.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct ConfigFileReport {
    pub values_source: &'static str,
    pub apply_state: &'static str,
    pub apply_note: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved_not_applied: Option<SavedNotApplied>,
}

/// Why the saved file is not the running configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(not(test), allow(dead_code))]
pub struct SavedNotApplied {
    pub code: &'static str,
    pub message: &'static str,
    /// When the refusal was recorded (Unix milliseconds).
    pub since: i64,
}

/// Compare the file a handler has just read with the watcher's last decision.
///
/// `now_ms` only stands in for a refusal time the watcher did not record; it
/// never invents a state.
#[cfg_attr(not(test), allow(dead_code))]
pub fn report(
    status: Option<&ConfigFileStatus>,
    file_bytes: &[u8],
    now_ms: i64,
) -> ConfigFileReport {
    let file_hash = content_hash(file_bytes);
    let state = match status {
        None => "unknown",
        // A status whose watcher never finished its baseline cannot confirm
        // anything: "pending" is only for a running watcher (C2/C3).
        Some(status) if !status.watcher_running => "unknown",
        Some(status) => {
            if status.applied_hash.as_deref() == Some(file_hash.as_str()) {
                "applied"
            } else if status
                .rejection
                .as_ref()
                .is_some_and(|rejection| rejection.content_hash == file_hash)
            {
                "refused"
            } else {
                // The watcher exists but has not judged these bytes yet:
                // debouncing, freshly edited, or its first pass is still to come.
                "pending"
            }
        }
    };
    let saved_not_applied = match (state, status) {
        ("refused", Some(status)) => status.rejection.as_ref().map(|rejection| SavedNotApplied {
            code: rejection.code,
            message: rejection_message(rejection.code),
            since: if rejection.at_ms > 0 {
                rejection.at_ms
            } else {
                now_ms
            },
        }),
        _ => None,
    };
    ConfigFileReport {
        values_source: "saved_file",
        apply_state: state,
        apply_note: apply_note(state),
        saved_not_applied,
    }
}

/// The report for a GET whose bytes are the running configuration because there
/// is no saved file: no config path set, or the file is absent (row 26).
///
/// The page shows exactly what the proxy runs, so there is nothing to compare
/// with the watcher and no notice to show — whatever the watcher's own state.
/// Nothing is hashed here, so the report cannot carry a hash, a path or a value
/// (S1).
#[cfg_attr(not(test), allow(dead_code))]
pub fn report_without_saved_file() -> ConfigFileReport {
    ConfigFileReport {
        values_source: "running_config",
        apply_state: "no_saved_file",
        apply_note: "There is no saved configuration file, so this page shows the configuration the proxy is running.",
        saved_not_applied: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_MS: i64 = 1_700_000_000_000;

    #[test]
    fn the_states_follow_the_hashes() {
        let applied_bytes = b"{\"version\":\"1\"}";
        let refused_bytes = b"{\"version\":\"2\"}";
        let other_bytes = b"{\"version\":\"3\"}";
        let applied = content_hash(applied_bytes);
        let refused = content_hash(refused_bytes);

        // No status at all: the watcher is off or not wired.
        assert_eq!(report(None, refused_bytes, NOW_MS).apply_state, "unknown");

        let mut status = ConfigFileStatus::new();
        status.publish_applied(applied.clone());
        status.set_watcher_running(true);
        assert_eq!(
            report(Some(&status), applied_bytes, NOW_MS).apply_state,
            "applied"
        );

        status.publish_rejection(refused.clone(), "validation_failed", NOW_MS);
        let refused_report = report(Some(&status), refused_bytes, NOW_MS);
        assert_eq!(refused_report.apply_state, "refused");
        assert_eq!(refused_report.values_source, "saved_file");
        let saved = refused_report.saved_not_applied.expect("a reason");
        assert_eq!(saved.code, "validation_failed");
        assert_eq!(saved.since, NOW_MS);

        assert_eq!(
            report(Some(&status), other_bytes, NOW_MS).apply_state,
            "pending"
        );
    }

    /// A file that changed before the old rejection was recorded is pending,
    /// never "refused" (C4).
    #[test]
    fn a_newer_file_before_the_old_rejection_is_pending_not_refused() {
        let old_bytes = b"old file";
        let new_bytes = b"new file";
        let mut status = ConfigFileStatus::new();
        status.set_watcher_running(true);
        status.publish_applied(content_hash(old_bytes));
        status.publish_rejection(content_hash(old_bytes), "apply_failed", NOW_MS);
        let stated = report(Some(&status), new_bytes, NOW_MS);
        assert_eq!(stated.apply_state, "pending");
        assert!(stated.saved_not_applied.is_none());
    }

    /// An applied hash is never overwritten by a rejection for the same bytes
    /// (C1), and a later success clears the rejection (C4).
    #[test]
    fn an_applied_hash_wins_over_a_stale_rejection() {
        let bytes = b"same bytes";
        let hash = content_hash(bytes);
        let mut status = ConfigFileStatus::new();
        status.set_watcher_running(true);
        status.publish_rejection(hash.clone(), "apply_failed", NOW_MS);
        status.publish_applied(hash.clone());
        let stated = report(Some(&status), bytes, NOW_MS);
        assert_eq!(stated.apply_state, "applied");
        assert!(stated.saved_not_applied.is_none());
        // A rejection for the applied bytes afterwards is ignored: it is not
        // even stored (C1), so it cannot resurface later.
        status.publish_rejection(hash, "apply_failed", NOW_MS + 1);
        assert!(status.rejection.is_none(), "{:?}", status.rejection);
        assert_eq!(
            report(Some(&status), bytes, NOW_MS + 2).apply_state,
            "applied"
        );
    }

    /// A status the watcher never marked running reports "unknown", even for
    /// bytes it has a hash or a rejection for: only a running watcher can say
    /// "pending", "applied" or "refused" (brief, C2/C3).
    #[test]
    fn a_watcher_that_never_started_reports_unknown() {
        let bytes = b"saved file";
        let mut status = ConfigFileStatus::new();
        assert_eq!(report(Some(&status), bytes, NOW_MS).apply_state, "unknown");
        status.publish_rejection(content_hash(bytes), "validation_failed", NOW_MS);
        let stated = report(Some(&status), bytes, NOW_MS);
        assert_eq!(stated.apply_state, "unknown");
        assert!(stated.saved_not_applied.is_none());
        status.set_watcher_running(true);
        assert_eq!(report(Some(&status), bytes, NOW_MS).apply_state, "refused");
    }

    /// With no saved file there is nothing to compare: the GET says its values
    /// came from the running configuration and shows no notice, whatever the
    /// watcher is doing (row 26).
    #[test]
    fn a_missing_saved_file_reports_the_running_config() {
        let report = report_without_saved_file();
        assert_eq!(report.values_source, "running_config");
        assert_eq!(report.apply_state, "no_saved_file");
        assert_eq!(
            report.apply_note,
            "There is no saved configuration file, so this page shows the configuration the proxy is running."
        );
        assert!(report.saved_not_applied.is_none());
        // S1: the fixed fields are text only — no hash, path or value can ride
        // along, and the body is just those four fields.
        let body = serde_json::to_string(&report).unwrap();
        assert_eq!(
            body,
            concat!(
                "{\"values_source\":\"running_config\",\"apply_state\":\"no_saved_file\",",
                "\"apply_note\":\"There is no saved configuration file, so this page shows ",
                "the configuration the proxy is running.\"}"
            )
        );
        assert!(!body.contains(&content_hash(b"/etc/modelwarden/config.json")));
        let hex_run = body
            .as_bytes()
            .windows(16)
            .any(|window| window.iter().all(u8::is_ascii_hexdigit));
        assert!(!hex_run, "no hash-like hex in the body: {body}");
    }

    #[test]
    fn an_unknown_code_gets_the_fixed_fallback() {
        let bytes = b"x";
        let mut status = ConfigFileStatus::new();
        status.set_watcher_running(true);
        status.publish_rejection(content_hash(bytes), "some_future_code", NOW_MS);
        let stated = report(Some(&status), bytes, NOW_MS);
        let saved = stated.saved_not_applied.expect("a reason");
        assert_eq!(
            saved.message,
            "The saved configuration file was not applied. The proxy is running the last applied configuration."
        );
        assert!(
            !saved.message.contains("some_future_code"),
            "{}",
            saved.message
        );
        for code in REJECTION_CODES {
            assert!(!rejection_message(code).contains(code), "{code}");
        }
    }
}
