//! Two proxy instances can share one chain file: on Windows and macOS the
//! default audit directory is absolute, so every instance started from a
//! default configuration writes the same `audit_chain_evidence.jsonl`. Each
//! process has its own writer, so appends must be serialized across processes
//! and each append must continue from the other process's tail.
//!
//! The parent test starts child copies of this test binary that append to one
//! chain at the same time, then verifies the combined file.

use ed25519_dalek::SigningKey;
use mw_core::audit_chain::{AuditChainWriter, ChainVerifier};
use serde_json::json;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const CHILD_PATH: &str = "MW_AUDIT_CHAIN_CHILD_PATH";
const CHILD_MODE: &str = "MW_AUDIT_CHAIN_CHILD_MODE";
const CHILD_ID: &str = "MW_AUDIT_CHAIN_CHILD_ID";
const CHILDREN: u64 = 4;
const APPENDS: u64 = 30;
const BOUNDED_WINDOW: usize = 16;

fn key() -> SigningKey {
    SigningKey::from_bytes(&[23u8; 32])
}

fn writer(path: &Path, mode: &str) -> AuditChainWriter {
    match mode {
        "full" => AuditChainWriter::new(path, 5, key()).unwrap(),
        "bounded" => {
            AuditChainWriter::new_bounded_digest_only(path, key(), BOUNDED_WINDOW).unwrap()
        }
        other => panic!("unknown child mode {other}"),
    }
}

/// Child process body. It does nothing unless the parent set its environment,
/// so a plain `--ignored` run passes without touching any file.
#[test]
#[ignore = "child process of chain_appends_from_several_processes_form_one_valid_chain"]
fn audit_chain_cross_process_child() {
    let Some(path) = std::env::var_os(CHILD_PATH) else {
        return;
    };
    let mode = std::env::var(CHILD_MODE).unwrap();
    let id = std::env::var(CHILD_ID).unwrap();
    let writer = writer(Path::new(&path), &mode);
    for n in 0..APPENDS {
        writer
            .append(&json!({"child": id, "n": n}))
            .unwrap_or_else(|error| panic!("child {id} append {n}: {error}"));
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn chain_appends_from_several_processes_form_one_valid_chain() {
    let exe = std::env::current_exe().unwrap();
    for mode in ["full", "bounded"] {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let path = dir.path().join("audit_chain_evidence.jsonl");
        let children: Vec<_> = (0..CHILDREN)
            .map(|id| {
                Command::new(&exe)
                    .args([
                        "--exact",
                        "audit_chain_cross_process_child",
                        "--ignored",
                        "--test-threads=1",
                    ])
                    .env(CHILD_PATH, &path)
                    .env(CHILD_MODE, mode)
                    .env(CHILD_ID, id.to_string())
                    .spawn()
                    .unwrap()
            })
            .collect();
        for child in children {
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{mode}: a child failed: {}",
                String::from_utf8_lossy(&output.stdout)
            );
        }

        let bytes = std::fs::read(&path).unwrap();
        let (report, tip) =
            ChainVerifier::verify_snapshot(&bytes, &key().verifying_key().to_bytes());
        assert!(report.valid, "{mode}: the shared chain forked: {report:?}");
        assert_eq!(
            tip.map(|entry| entry.seq),
            Some(CHILDREN * APPENDS),
            "{mode}: every append from every process must get its own sequence number"
        );
        match mode {
            "full" => assert_eq!(
                report.records_checked,
                CHILDREN * APPENDS,
                "{mode}: {report:?}"
            ),
            _ => assert!(
                (BOUNDED_WINDOW as u64..(BOUNDED_WINDOW as u64 * 2))
                    .contains(&report.records_checked),
                "{mode}: records_checked={} outside 2-segment bound [{}..{}): {report:?}",
                report.records_checked,
                BOUNDED_WINDOW,
                BOUNDED_WINDOW * 2
            ),
        }
    }
}
