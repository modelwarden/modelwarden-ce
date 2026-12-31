//! Optional Linux container backend for hosts with a local Docker Engine.
//! No daemon access or host mounts are passed to the guest. The selected
//! image and its isolated Python runtime are trusted parts of the launcher.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mw_core::config::McpServerConfig;
use std::{collections::BTreeMap, io, path::Path};
use zeroize::Zeroizing;

const BOOTSTRAP: &str = include_str!("guest.py");
const FILE_BUDGET: usize = 64 * 1024 * 1024;
#[cfg(target_os = "macos")]
const DOCKER: &str = "/Applications/Docker.app/Contents/Resources/bin/docker";
#[cfg(windows)]
const DOCKER: &str = r"C:\Program Files\Docker\Docker\resources\bin\docker.exe";
#[cfg(not(any(windows, target_os = "macos")))]
const DOCKER: &str = "/usr/bin/docker";
#[cfg(windows)]
const SOCKET: &str = "--host=npipe:////./pipe/docker_engine";
#[cfg(not(windows))]
const SOCKET: &str = "--host=unix:///var/run/docker.sock";

pub(super) struct Launch {
    pub(super) args: Vec<String>,
    pub(super) frame: Zeroizing<Vec<u8>>,
}

// Copy from the opened file, never from a second traversal of the supplied
// host pathname. Linux reuses the namespace launcher's pinned grant.
fn copy_grant(path: &Path, remaining: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    use std::io::Read;
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "aarch64", target_arch = "x86_64")
    ))]
    let file = {
        use std::os::fd::AsRawFd;
        let handle = super::isolated::grant(path.to_str().ok_or(io::ErrorKind::InvalidInput)?)?;
        std::fs::File::open(format!("/proc/self/fd/{}", handle.as_raw_fd()))?
    };
    #[cfg(target_os = "macos")]
    let file = {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)?;
        if file.metadata()?.nlink() != 1 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        file
    };
    #[cfg(not(any(
        target_os = "macos",
        all(
            target_os = "linux",
            any(target_arch = "aarch64", target_arch = "x86_64")
        )
    )))]
    let file = mw_core::sensitive_file::open_protected_file(
        path,
        mw_core::sensitive_file::ProtectedFileAccess::ReadOnly,
    )?
    .into_file();
    if !file.metadata()?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(remaining as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > remaining {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

impl Launch {
    pub(super) fn prepare(
        config: &McpServerConfig,
        argv: &[String],
        env: &BTreeMap<String, String>,
    ) -> io::Result<Self> {
        if !config.validate_launch().is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let image = config
            .container_image_id
            .as_ref()
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut files = BTreeMap::new();
        let mut remaining = FILE_BUDGET;
        for (target, source) in &config.read_only_files {
            let path = Path::new(source);
            for ancestor in path.ancestors() {
                let meta = ancestor.symlink_metadata()?;
                if meta.is_symlink() {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
            }
            let bytes = copy_grant(path, remaining)?;
            remaining = remaining
                .checked_sub(bytes.len())
                .ok_or(io::ErrorKind::InvalidData)?;
            files.insert(target, STANDARD.encode(bytes.as_slice()));
        }
        #[derive(serde::Serialize)]
        struct Frame<'a> {
            argv: &'a [String],
            env: &'a BTreeMap<String, String>,
            files: BTreeMap<&'a String, String>,
        }
        let mut frame = Zeroizing::new(vec![0u8; 8]);
        serde_json::to_writer(&mut *frame, &Frame { argv, env, files })?;
        let size = (frame.len() - 8) as u64;
        frame[..8].copy_from_slice(&size.to_be_bytes());
        // The fixed bootstrap alone starts as guest UID 0 to create immutable
        // copies owned by a different user. It never interprets a shell line.
        let args = [
            DOCKER,
            SOCKET,
            "run",
            "--rm",
            "--interactive",
            "--pull=never",
            "--network=none",
            "--ipc=private",
            "--read-only",
            "--no-healthcheck",
            "--security-opt=no-new-privileges:true",
            "--cap-drop=ALL",
            "--cap-add=SETUID",
            "--cap-add=SETGID",
            "--user=0:0",
            "--log-driver=none",
            "--tmpfs=/work:rw,nosuid,nodev,noexec,size=64m,mode=0755",
            "--tmpfs=/tmp:rw,nosuid,nodev,size=64m,mode=1777",
            "--workdir=/",
            "--entrypoint=/usr/bin/python3",
            image.as_str(),
            "-I",
            "-S",
            "-c",
            BOOTSTRAP,
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        Ok(Self { args, frame })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use mw_core::config::McpServerTransport;
    #[test]
    fn only_a_pinned_guest_receives_the_configured_argv_and_environment() {
        let mut server = McpServerConfig {
            transport: McpServerTransport::ContainerStdio,
            command: vec!["/opt/sample".into(), "hidden-argument".into()],
            ..Default::default()
        };
        let env = BTreeMap::from([("SAMPLE".into(), "hidden-value".into())]);
        for bad in ["", "image:latest", "--privileged", "sha256:0123"] {
            server.container_image_id = Some(bad.into());
            assert!(Launch::prepare(&server, &server.command, &env).is_err());
        }
        server.container_image_id = Some(format!("sha256:{}", "1".repeat(64)));
        let prepared = Launch::prepare(&server, &server.command, &env).unwrap();
        for required in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--rm",
        ] {
            assert!(prepared.args.iter().any(|arg| arg == required));
        }
        assert!(!prepared.args.join(" ").contains("hidden-"));
        assert_eq!(
            u64::from_be_bytes(prepared.frame[..8].try_into().unwrap()),
            (prepared.frame.len() - 8) as u64
        );
        let frame: serde_json::Value = serde_json::from_slice(&prepared.frame[8..]).unwrap();
        assert_eq!(frame["env"]["SAMPLE"], "hidden-value");
        assert_eq!(frame["argv"][1], "hidden-argument");
    }
}
