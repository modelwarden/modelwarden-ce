//! Linux-only isolation for a locally configured stdio child.
//!
//! The trusted launcher gets a clean environment and fixed runtime mounts.
//! Caller-selected environment values travel in an anonymous options file,
//! never in the launcher's environment or command line. The final separator
//! keeps a server's argv out of Bubblewrap's option parser.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Seek, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use tokio::process::Command;

const LAUNCHER: &str = "/usr/bin/bwrap";

fn owned(fd: libc::c_long) -> io::Result<File> {
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful syscall returned a newly owned descriptor.
    let file = unsafe { File::from_raw_fd(fd as i32) };
    if file.as_raw_fd() < 3 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

fn buffer(data: &[u8]) -> io::Result<File> {
    // SAFETY: the fixed C string is valid for this call.
    let mut file =
        owned(unsafe { libc::memfd_create(c"mcp-launch".as_ptr(), libc::MFD_CLOEXEC).into() })?;
    file.write_all(data)?;
    file.rewind()?;
    Ok(file)
}

/// Pin the file itself before forking. No symlink in the path is followed,
/// no device is opened for I/O, and the launcher binds the checked fd.
pub(super) fn grant(path: &str) -> io::Result<File> {
    let path = Path::new(path);
    if !path.is_absolute()
        || ["/proc", "/sys", "/dev"]
            .iter()
            .any(|dir| path.starts_with(dir))
    {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let source = CString::new(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: zero is the specified default for each open_how field.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = (libc::O_PATH | libc::O_CLOEXEC) as u64;
    how.resolve = libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_MAGICLINKS;
    // SAFETY: both pointers are live for the syscall and the structure size
    // describes exactly the supplied open_how.
    let file = owned(unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            &how,
            std::mem::size_of_val(&how),
        )
    })?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(file)
}

/// Extra protection beyond the network namespace. Reject network sockets,
/// including non-IP families, and asynchronous socket creation. Private
/// socket pairs used by runtimes for event loops are still available.
/// Classic BPF instructions are native-endian {u16 code, u8 jt, u8 jf, u32 k}.
fn offline_filter() -> io::Result<File> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    let mut bytes = Vec::new();
    let mut emit = |code: u16, yes: u8, no: u8, val: u32| {
        bytes.extend(code.to_ne_bytes());
        bytes.extend([yes, no]);
        bytes.extend(val.to_ne_bytes());
    };
    const LOAD: u16 = 0x20; // BPF_LD | BPF_W | BPF_ABS
    const EQUAL: u16 = 0x15; // BPF_JMP | BPF_JEQ | BPF_K
    const RETURN: u16 = 0x06; // BPF_RET | BPF_K
    const DENY: u32 = libc::SECCOMP_RET_ERRNO | libc::EPERM as u32;
    emit(LOAD, 0, 0, 4); // seccomp_data.arch
    emit(EQUAL, 1, 0, ARCH);
    emit(RETURN, 0, 0, DENY);
    emit(LOAD, 0, 0, 0); // seccomp_data.nr
    emit(0x35, 0, 1, 0x4000_0000); // Reject alternate syscall tables (x32).
    emit(RETURN, 0, 0, DENY);
    for nr in [
        libc::SYS_socket,
        libc::SYS_connect,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
    ] {
        emit(EQUAL, 0, 1, nr as u32);
        emit(RETURN, 0, 0, DENY);
    }
    emit(RETURN, 0, 0, libc::SECCOMP_RET_ALLOW);
    buffer(&bytes)
}

pub(super) fn command(
    argv: &[String],
    environment: &BTreeMap<String, String>,
    files: &BTreeMap<String, String>,
) -> io::Result<Command> {
    let launcher = std::fs::symlink_metadata(LAUNCHER)?;
    if !launcher.is_file() || launcher.uid() != 0 || launcher.mode() & 0o6022 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let filter = offline_filter()?;
    let filter_fd = filter.as_raw_fd().to_string();
    let mut keep = vec![filter];
    let mut options = Vec::new();
    let mut args = |words: &[&str]| {
        for word in words {
            options.extend(word.as_bytes());
            options.push(0);
        }
    };
    args(&[
        "--unshare-user",
        "--uid",
        "65534",
        "--gid",
        "65534",
        "--unshare-net",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-uts",
        "--unshare-cgroup",
        "--disable-userns",
        "--assert-userns-disabled",
        "--new-session",
        "--die-with-parent",
        "--cap-drop",
        "ALL",
        "--hostname",
        "mcp",
        "--clearenv",
        "--setenv",
        "PATH",
        "/usr/bin:/bin",
        "--setenv",
        "HOME",
        "/tmp/home",
        "--setenv",
        "TMPDIR",
        "/tmp",
        "--ro-bind",
        "/usr/bin",
        "/usr/bin",
        "--ro-bind",
        "/usr/lib",
        "/usr/lib",
        "--symlink",
        "usr/bin",
        "/bin",
    ]);
    for dir in ["/lib", "/lib64", "/usr/lib64", "/usr/share/nodejs"] {
        if Path::new(dir).try_exists()? {
            args(&["--ro-bind", dir, dir]);
        }
    }
    args(&[
        "--proc",
        "/proc",
        "--remount-ro",
        "/proc",
        "--dev",
        "/dev",
        "--size",
        "67108864",
        "--tmpfs",
        "/tmp",
        "--perms",
        "0700",
        "--dir",
        "/tmp/home",
        "--dir",
        "/work",
        "--chdir",
        "/work",
    ]);
    for (name, value) in environment {
        // The helper uses a NUL-delimited option stream. A resolved value,
        // including one loaded from a protected file, must remain one value.
        if name.contains(['=', '\0']) || value.contains('\0') {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        args(&["--setenv", name, value]);
    }
    for (name, source) in files {
        let file = grant(source)?;
        args(&[
            "--ro-bind-fd",
            &file.as_raw_fd().to_string(),
            &format!("/work/{name}"),
        ]);
        keep.push(file);
    }
    args(&["--remount-ro", "/", "--seccomp", &filter_fd]);
    let options = buffer(&options)?;
    let mut cmd = Command::new(LAUNCHER);
    cmd.env_clear()
        .current_dir("/")
        .stderr(Stdio::null())
        .arg("--args")
        .arg(options.as_raw_fd().to_string())
        .arg("--")
        .args(argv);
    keep.push(options);
    // SAFETY: all descriptor ownership stays with the command in the parent.
    // The child has a private descriptor table. Only async-signal-safe syscalls
    // run here. Bubblewrap consumes these fds before executing the server.
    unsafe {
        cmd.pre_exec(move || {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(
                    libc::SYS_close_range,
                    3u32,
                    u32::MAX,
                    libc::CLOSE_RANGE_CLOEXEC,
                ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            for file in &keep {
                if libc::fcntl(file.as_raw_fd(), libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });
    }
    Ok(cmd)
}
