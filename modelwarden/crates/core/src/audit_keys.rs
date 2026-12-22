//! Owner-only local signing identity for baseline audit evidence. Explicitly
//! configured keys are never generated or replaced by this module.

use std::io;
use std::path::Path;
use std::sync::Mutex;

use ed25519_dalek::SigningKey;

// Implicit key creation is startup-only work. Keep every protected directory
// precondition and publication step in one process before another initializer
// can mutate the same namespace.
static IMPLICIT_BASELINE_KEY_INIT: Mutex<()> = Mutex::new(());

pub(crate) fn baseline_signing_key(
    log_dir: &Path,
    configured_path: &str,
) -> io::Result<SigningKey> {
    if !configured_path.trim().is_empty() {
        return read_key(Path::new(configured_path));
    }
    let _init_guard = IMPLICIT_BASELINE_KEY_INIT
        .lock()
        .map_err(|_| io::Error::other("implicit audit signing-key init lock poisoned"))?;
    crate::sensitive_file::create_private_directory(log_dir)?;
    let path = log_dir.join(".audit-chain-signing-key");
    match read_key(&path) {
        Ok(key) => return Ok(key),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    // Lost keys require operator recovery. Generating a replacement identity
    // beside existing evidence (active files, signed tips, rotated segments,
    // or quarantine files) would break verification of the old chain.
    if has_existing_chain_artifacts(log_dir)? {
        return Err(io::Error::other(
            "audit signing key is missing beside existing evidence; restore its signing key",
        ));
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *bytes).map_err(|error| io::Error::other(error.to_string()))?;
    let temporary = log_dir.join(format!(".audit-key-{}.tmp", uuid::Uuid::new_v4()));
    crate::sensitive_file::write_sensitive_file_sync(&temporary, &*bytes)?;
    // Publishing a fully written inode with create-only hard_link avoids both
    // partial key reads and replacing another constructor/process's key.
    let result = std::fs::hard_link(&temporary, &path);
    let _ = std::fs::remove_file(&temporary);
    match result {
        Ok(()) => Ok(SigningKey::from_bytes(&bytes)),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => read_key(&path),
        Err(error) => Err(error),
    }
}

fn has_existing_chain_artifacts(log_dir: &Path) -> io::Result<bool> {
    let entries = match std::fs::read_dir(log_dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let file_name = entry.file_name();
        let name = file_name.to_string_lossy();
        let matches_active = name == "audit_chain_evidence.jsonl" || name == "audit_chain.jsonl";
        let matches_artifact = name.starts_with("audit_chain_evidence.jsonl.")
            || name.starts_with("audit_chain.jsonl.")
            || name.starts_with("audit_chain_evidence.seg-")
            || name.starts_with("audit_chain.seg-");
        if !matches_active && !matches_artifact {
            continue;
        }
        let metadata = std::fs::symlink_metadata(entry.path())?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(io::Error::other(
                "audit chain artifact is a symlink or non-regular file; refusing implicit key generation",
            ));
        }
        if matches_artifact || metadata.len() > 0 {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_key(path: &Path) -> io::Result<SigningKey> {
    let protected = crate::sensitive_file::read_sensitive_file_sync(path, 32)?;
    let bytes: [u8; 32] = protected.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "audit signing key must contain 32 bytes",
        )
    })?;
    Ok(SigningKey::from_bytes(&bytes))
}

pub(crate) fn baseline_verification_key(
    log_dir: &Path,
    configured_path: &str,
) -> io::Result<[u8; 32]> {
    let path = if configured_path.trim().is_empty() {
        log_dir.join(".audit-chain-signing-key")
    } else {
        configured_path.into()
    };
    Ok(read_key(&path)?.verifying_key().to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn baseline_key_is_stable_and_never_silently_replaced() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = dir.path().join("private-logs");
        crate::sensitive_file::create_private_directory(&log_dir).unwrap();
        let first = baseline_signing_key(&log_dir, "").unwrap();
        let second = baseline_signing_key(&log_dir, "").unwrap();
        assert_eq!(first.verifying_key(), second.verifying_key());
        assert_eq!(
            crate::sensitive_file::read_sensitive_file_sync(
                &log_dir.join(".audit-chain-signing-key"),
                32,
            )
            .unwrap()
            .as_slice(),
            first.to_bytes().to_vec()
        );
        assert!(!std::fs::read_dir(&log_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".audit-key-")
        }));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(log_dir.join(".audit-chain-signing-key"))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        std::fs::write(
            log_dir.join("audit_chain_evidence.jsonl"),
            b"existing evidence",
        )
        .unwrap();
        std::fs::remove_file(log_dir.join(".audit-chain-signing-key")).unwrap();
        assert!(baseline_signing_key(&log_dir, "").is_err());
        assert!(!log_dir.join(".audit-chain-signing-key").exists());
    }

    #[test]
    fn concurrent_first_use_publishes_one_complete_identity() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = dir.path().join("private-logs");
        crate::sensitive_file::create_private_directory(&log_dir).unwrap();
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = log_dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    baseline_signing_key(&path, "").unwrap().verifying_key()
                })
            })
            .collect();
        let keys: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert!(keys.iter().all(|key| *key == keys[0]));
    }

    #[test]
    fn concurrent_first_use_creates_absent_directory_without_temp_residue() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = dir.path().join("initially-absent-logs");
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let path = log_dir.clone();
                let barrier = barrier.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    baseline_signing_key(&path, "").unwrap().verifying_key()
                })
            })
            .collect();
        let keys: Vec<_> = threads
            .into_iter()
            .map(|thread| thread.join().unwrap())
            .collect();
        assert!(keys.iter().all(|key| *key == keys[0]));
        assert!(log_dir.is_dir());
        let has_temp_residue = std::fs::read_dir(&log_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".audit-key-")
        });
        assert!(!has_temp_residue);
    }

    #[test]
    fn configured_key_bypasses_implicit_directory_initialization() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let configured_dir = dir.path().join("configured");
        crate::sensitive_file::create_private_directory(&configured_dir).unwrap();
        let configured_path = configured_dir.join("signing-key");
        let bytes = [7u8; 32];
        crate::sensitive_file::write_sensitive_file_sync(&configured_path, &bytes).unwrap();

        let implicit_dir = dir.path().join("must-remain-absent");
        let configured_text = configured_path.to_string_lossy().into_owned();
        let implicit_dir_for_thread = implicit_dir.clone();
        let guard = IMPLICIT_BASELINE_KEY_INIT.lock().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            sender
                .send(
                    baseline_signing_key(&implicit_dir_for_thread, &configured_text)
                        .map(|key| key.to_bytes()),
                )
                .unwrap();
        });
        let before_release = receiver.recv_timeout(std::time::Duration::from_secs(2));
        let bypassed_mutex = before_release.is_ok();
        drop(guard);
        let delivered = match before_release {
            Ok(result) => result,
            Err(_) => receiver
                .recv_timeout(std::time::Duration::from_secs(2))
                .expect("configured-key worker did not finish after mutex release"),
        };
        thread.join().unwrap();
        assert!(
            bypassed_mutex,
            "configured key path must bypass implicit initialization mutex"
        );
        assert_eq!(delivered.unwrap(), bytes);
        assert!(!implicit_dir.exists());
    }

    #[test]
    fn malformed_existing_key_is_preserved_without_temp_residue() {
        let dir = crate::sensitive_file::private_test_tempdir().unwrap();
        let log_dir = dir.path().join("malformed-key-logs");
        crate::sensitive_file::create_private_directory(&log_dir).unwrap();
        let path = log_dir.join(".audit-chain-signing-key");
        let malformed = [1u8, 2, 3];
        crate::sensitive_file::write_sensitive_file_sync(&path, &malformed).unwrap();

        assert!(baseline_signing_key(&log_dir, "").is_err());
        assert_eq!(
            crate::sensitive_file::read_sensitive_file_sync(&path, 32)
                .unwrap()
                .as_slice(),
            malformed
        );
        assert!(!std::fs::read_dir(&log_dir).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".audit-key-")
        }));
    }

    #[test]
    fn rotated_segment_tip_or_quarantine_blocks_implicit_key_generation() {
        for artifact_name in [
            "audit_chain_evidence.jsonl.tip",
            "audit_chain.seg-1-5.jsonl",
            "audit_chain.jsonl.torn-12345-abcd",
        ] {
            let dir = crate::sensitive_file::private_test_tempdir().unwrap();
            let log_dir = dir.path().join("logs");
            crate::sensitive_file::create_private_directory(&log_dir).unwrap();
            std::fs::write(log_dir.join(artifact_name), b"artifact").unwrap();
            assert!(
                baseline_signing_key(&log_dir, "").is_err(),
                "{artifact_name} must prevent implicit audit signing-key generation"
            );
            assert!(!log_dir.join(".audit-chain-signing-key").exists());
        }
    }
}
