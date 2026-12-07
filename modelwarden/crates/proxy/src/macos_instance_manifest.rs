//! macOS publication only. All filesystem access crosses the existing
//! protected-file boundary (private owner, 0700 directories, 0600 files).

use super::*;
use mw_core::sensitive_file::{
    create_private_directory_tree, read_sensitive_file_snapshot_sync, read_sensitive_file_sync,
    remove_protected_file_if_identity, write_protected_file_sync,
};
use sha2::{Digest, Sha256};
use std::{
    io,
    net::SocketAddr,
    os::unix::{ffi::OsStrExt, fs::MetadataExt},
    path::{Path, PathBuf},
};

pub struct PublishedManifest {
    path: PathBuf,
    pid: u32,
    identity: UnixIdentity,
}

impl Drop for PublishedManifest {
    fn drop(&mut self) {
        if let Ok(snapshot) = read_sensitive_file_snapshot_sync(&self.path, MAX_MANIFEST_BYTES)
            && let Ok(current) = InstanceManifest::decode(&snapshot.bytes)
            && current.pid == self.pid
            && current.unix_identity == Some(self.identity)
        {
            let _ = remove_protected_file_if_identity(&self.path, &snapshot.identity);
        }
    }
}

/// A config is not an instance on Unix: preserve all live PIDs for the same
/// config. The digest is computed over canonical pathname bytes, never argv.
pub fn manifest_basename(config_digest: &str, pid: u32) -> String {
    format!("{config_digest}-{pid}.json")
}

fn publish_at(directory: &Path, manifest: &InstanceManifest) -> io::Result<PublishedManifest> {
    let identity = manifest
        .unix_identity
        .ok_or_else(|| io::Error::other("missing Unix process identity"))?;
    let bytes = manifest.encode().map_err(io::Error::other)?;
    create_private_directory_tree(directory)?;
    let path = directory.join(manifest_basename(&manifest.config_digest, manifest.pid));
    write_protected_file_sync(&path, &bytes).map_err(io::Error::other)?;
    Ok(PublishedManifest {
        path,
        pid: manifest.pid,
        identity,
    })
}

/// Publish only after binding the listener. If the saved config or native
/// identity cannot be read safely, return an error and keep serving without
/// advertising an automatically restartable instance.
pub fn publish_current(
    config_path: &Path,
    listen_addr: SocketAddr,
    options: &ServeOptions,
    launch_mode: LaunchMode,
) -> io::Result<PublishedManifest> {
    let canonical_config = std::fs::canonicalize(config_path)?;
    let config_digest = format!(
        "{:x}",
        Sha256::digest(canonical_config.as_os_str().as_bytes())
    );
    let working_directory = std::env::current_dir()
        .and_then(std::fs::canonicalize)
        .map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("working directory unavailable: {error}"),
            )
        })?;
    let (env_names_set, tls_enabled, tls_cert_path) = {
        let bytes = read_sensitive_file_sync(
            config_path,
            mw_core::sensitive_file::MAX_TRACKED_CONFIG_BYTES,
        )?;
        let document: Value = serde_json::from_slice(&bytes).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "config document is not JSON")
        })?;
        let (tls_enabled, tls_cert_path) =
            extract_manifest_tls_fields(&document, &working_directory)?;
        (
            env_names_set(&document, |name| std::env::var_os(name).is_some()),
            tls_enabled,
            tls_cert_path,
        )
    };
    let mut env_names_set = env_names_set;
    // Private IPC path resolution requires the GUI launch session's TMPDIR.
    // Only its name is persisted; restart reads its value from the helper.
    if std::env::var_os("TMPDIR").is_some() {
        env_names_set.push("TMPDIR".to_owned());
        env_names_set.sort();
        env_names_set.dedup();
    }
    let executable = std::fs::canonicalize(std::env::current_exe()?)?;
    let executable_metadata = std::fs::metadata(&executable)?;
    let process = crate::macos_installer_restart::process_identity(std::process::id())?
        .ok_or_else(|| io::Error::other("current process identity unavailable"))?;
    // Bind to the executable at publication, and refuse a pathname that has
    // already been replaced beneath this running process.
    if process.device != executable_metadata.dev() || process.inode != executable_metadata.ino() {
        return Err(io::Error::other(
            "executable vnode changed before publication",
        ));
    }
    let identity = UnixIdentity {
        start_time_us: process.start_time_us,
        device: executable_metadata.dev(),
        inode: executable_metadata.ino(),
    };
    let utf8_path = |path: &Path| -> io::Result<String> {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "manifest path is not UTF-8"))
    };
    let manifest = InstanceManifest {
        manifest_version: MANIFEST_VERSION,
        pid: std::process::id(),
        process_creation_filetime: 0,
        unix_identity: Some(identity),
        executable: utf8_path(&executable)?,
        config_path: utf8_path(&canonical_config)?,
        config_digest,
        listen_addr: listen_addr.to_string(),
        working_directory: utf8_path(&working_directory)?,
        launch_mode,
        host: options.host.clone(),
        port: options.port,
        tui: options.tui,
        init: options.init,
        restart_blockers: unix_restart_blockers(options, launch_mode, &env_names_set),
        env_names_set,
        tls_enabled,
        tls_cert_path,
    };
    let directory = mw_core::config_paths::state_dir()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no local state directory"))?
        .join("instances");
    publish_at(&directory, &manifest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    fn fixture(pid: u32) -> InstanceManifest {
        InstanceManifest {
            manifest_version: MANIFEST_VERSION,
            pid,
            process_creation_filetime: 0,
            unix_identity: Some(UnixIdentity {
                start_time_us: 1000 + u64::from(pid),
                device: 1,
                inode: 2,
            }),
            executable: "/usr/local/libexec/modelwarden/mw-proxy".into(),
            config_path: "/Users/tester/config.json".into(),
            config_digest: "a".repeat(64),
            listen_addr: "127.0.0.1:3758".into(),
            working_directory: "/Users/tester".into(),
            launch_mode: LaunchMode::Serve,
            host: None,
            port: None,
            tui: false,
            init: false,
            env_names_set: vec![],
            restart_blockers: vec![],
            tls_enabled: None,
            tls_cert_path: None,
        }
    }

    #[test]
    fn same_config_two_pids_survive_and_drop_only_removes_its_own_record() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let directory = root.path().join("instances");
        let first = publish_at(&directory, &fixture(1001)).unwrap();
        let second = publish_at(&directory, &fixture(1002)).unwrap();
        assert_ne!(first.path, second.path);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 2);
        for path in [&first.path, &second.path] {
            let metadata = std::fs::metadata(path).unwrap();
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert!(
                InstanceManifest::decode(
                    &read_sensitive_file_sync(path, MAX_MANIFEST_BYTES).unwrap()
                )
                .is_ok()
            );
        }
        assert_eq!(
            std::fs::metadata(&directory).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let second_path = second.path.clone();
        drop(first);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 1);
        assert!(second_path.exists());
        drop(second);
        assert_eq!(std::fs::read_dir(&directory).unwrap().count(), 0);
    }

    #[test]
    fn drop_preserves_a_replaced_process_record_and_symlink_publication_is_refused() {
        let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let directory = root.path().join("instances");
        let original = fixture(1001);
        let guard = publish_at(&directory, &original).unwrap();
        let path = guard.path.clone();
        let mut replacement = original.clone();
        replacement.unix_identity.as_mut().unwrap().start_time_us += 1;
        write_protected_file_sync(&path, &replacement.encode().unwrap()).unwrap();
        drop(guard);
        assert_eq!(
            InstanceManifest::decode(&read_sensitive_file_sync(&path, MAX_MANIFEST_BYTES).unwrap())
                .unwrap(),
            replacement
        );
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&directory, &alias).unwrap();
        assert!(publish_at(&alias, &fixture(1002)).is_err());
    }

    #[test]
    fn unix_config_identity_and_filename_are_pid_specific() {
        assert_eq!(
            manifest_basename(&"b".repeat(64), 42),
            format!("{}-42.json", "b".repeat(64))
        );
    }
}
