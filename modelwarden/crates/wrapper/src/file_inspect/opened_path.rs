//! Open and consume the checked object without reopening its pathname.
use std::fs::File;
use std::io;
use std::path::Path;

#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub(crate) fn open(canonical: &Path, directory: bool) -> io::Result<File> {
    use rustix::fs::{AtFlags, FileType, Mode, OFlags, open, openat, statat};
    use std::path::Component;

    // Canonicalization permits existing allowed symlinks. Every subsequent
    // component lookup is relative to an owned directory and refuses symlinks,
    // including replacements of an ancestor, not just the final filename.
    let mut components = canonical.components();
    if components.next() != Some(Component::RootDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected absolute path",
        ));
    }
    let directory_flags = directory_search_flags() | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let mut parent = open("/", directory_flags, Mode::empty())?;
    let mut components = components.peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unexpected path component",
            ));
        };
        if components.peek().is_none() {
            // review #15383, finding 1: a FIFO, device or socket is never
            // opened. Opening a FIFO for reading releases a writer waiting on
            // it, and opening a device has effects of its own, before any
            // verdict; checking the opened handle afterwards is too late. The
            // type is read through the held parent without following a link
            // and without opening the file. A link still fails the no-follow
            // open below, and folders keep their callers' handling.
            let kind =
                FileType::from_raw_mode(statat(&parent, name, AtFlags::SYMLINK_NOFOLLOW)?.st_mode);
            if !matches!(
                kind,
                FileType::RegularFile | FileType::Directory | FileType::Symlink
            ) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file or folder; never opened",
                ));
            }
            let mut flags = OFlags::RDONLY
                | OFlags::CLOEXEC
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::NOCTTY;
            if directory {
                flags |= OFlags::DIRECTORY;
            }
            let file: File = openat(&parent, name, flags, Mode::empty())?.into();
            // Bug 5: mandatory post-open `fstat` closes any narrow swap window
            // between `statat` and `openat` (e.g., regular file -> FIFO/device).
            let meta = file.metadata()?;
            if directory {
                if !meta.is_dir() {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "opened path is not a directory",
                    ));
                }
            } else if !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "opened path is not a regular file",
                ));
            } else {
                use std::os::unix::fs::MetadataExt;
                if meta.nlink() != 1 && !is_immutable_system_binary(canonical, &meta) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "opened path must have a single link (multiple hard links refused)",
                    ));
                }
            }
            return Ok(file);
        }
        parent = openat(
            &parent,
            name,
            directory_flags | OFlags::NOFOLLOW,
            Mode::empty(),
        )?;
    }
    // Listing the filesystem root also consumes an owned descriptor.
    if !directory {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened path is not a regular file",
        ));
    }
    Ok(openat(
        &parent,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?
    .into())
}

#[cfg(unix)]
fn is_immutable_system_binary(canonical: &Path, meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    if meta.uid() != 0 || (meta.mode() & 0o022) != 0 {
        return false;
    }
    const SYSTEM_PREFIXES: &[&str] = &[
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/usr/lib64/",
        "/usr/libexec/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/lib64/",
        "/nix/store/",
    ];
    let Some(path) = canonical.to_str() else {
        return false;
    };
    SYSTEM_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

#[cfg(unix)]
fn directory_search_flags() -> rustix::fs::OFlags {
    // O_PATH does not add a directory-read permission requirement to traversal.
    #[cfg(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia"
    ))]
    return rustix::fs::OFlags::PATH;
    #[cfg(target_vendor = "apple")]
    return rustix::fs::OFlags::from_bits_retain(libc::O_SEARCH as _);
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "freebsd",
        target_os = "fuchsia",
        target_vendor = "apple"
    )))]
    rustix::fs::OFlags::RDONLY
}

#[cfg(unix)]
pub(crate) fn directory_names(
    file: File,
    _canonical: &Path,
    limit: usize,
) -> io::Result<Vec<String>> {
    // Key by raw OS bytes so distinct invalid-UTF-8 filenames never collapse
    // into a single U+FFFD entry and defeat `limit` (R15-A-2).
    let mut entries = std::collections::BTreeMap::new();
    let mut scanned = 0usize;
    for entry in rustix::fs::Dir::new(file)? {
        let entry = entry?;
        let name = entry.file_name();
        let raw = name.to_bytes();
        if matches!(raw, b"." | b"..") {
            continue;
        }
        scanned += 1;
        entries
            .entry(raw.to_vec())
            .or_insert_with(|| name.to_string_lossy().into_owned());
        if scanned >= limit {
            break;
        }
    }
    Ok(entries.into_values().collect())
}

#[cfg(windows)]
pub(crate) fn windows_file_link_count(file: &File) -> io::Result<u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };

    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is an open handle kept live across the call and `info`
    // is a properly aligned mutable `BY_HANDLE_FILE_INFORMATION`.
    let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) };
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(info.nNumberOfLinks)
}

#[cfg(windows)]
fn is_windows_system_binary(canonical: &Path) -> bool {
    let lower = canonical
        .to_string_lossy()
        .trim_start_matches(r"\\?\")
        .to_ascii_lowercase();
    lower.starts_with(r"c:\windows\system32\")
        || lower.starts_with(r"c:\windows\syswow64\")
        || lower.starts_with(r"c:\windows\winsxs\")
}

#[cfg(windows)]
pub(crate) fn open(canonical: &Path, directory: bool) -> io::Result<File> {
    let file = windows::open(canonical, directory)?;
    if !directory {
        match windows_file_link_count(&file) {
            Ok(1) => {}
            Ok(n) if n > 1 && is_windows_system_binary(canonical) => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "opened path must have a single link (multiple hard links refused)",
                ));
            }
        }
    }
    Ok(file)
}

#[cfg(windows)]
pub(crate) fn directory_names(
    file: File,
    canonical: &Path,
    limit: usize,
) -> io::Result<Vec<String>> {
    windows::directory_names(file, canonical, limit)
}

// Other platform targets still require an opened-object implementation.
#[cfg(not(any(unix, windows)))]
pub(crate) fn open(canonical: &Path, directory: bool) -> io::Result<File> {
    let file = File::open(canonical)?;
    let meta = file.metadata()?;
    if directory {
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "opened path is not a directory",
            ));
        }
    } else if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened path is not a regular file",
        ));
    }
    Ok(file)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn directory_names(
    _file: File,
    canonical: &Path,
    limit: usize,
) -> io::Result<Vec<String>> {
    let mut entries = std::collections::BTreeSet::new();
    for entry in std::fs::read_dir(canonical)? {
        entries.insert(entry?.file_name().to_string_lossy().into_owned());
        if entries.len() >= limit {
            break;
        }
    }
    Ok(entries.into_iter().collect())
}

#[cfg(all(test, unix))]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// review #15383, finding 1: a FIFO is never opened, so a writer waiting
    /// on it is not released; a regular file and a folder still open.
    #[test]
    fn a_fifo_is_refused_before_it_is_opened() {
        let directory = tempfile::tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let fifo = top.join("pipe.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let released = Arc::new(AtomicBool::new(false));
        let writer = {
            let (fifo, released) = (fifo.clone(), released.clone());
            std::thread::spawn(move || {
                let opened = std::fs::OpenOptions::new().write(true).open(&fifo);
                released.store(true, Ordering::SeqCst);
                std::thread::sleep(std::time::Duration::from_secs(1));
                drop(opened);
            })
        };
        // Let the writer reach `open` first, so a bad build is caught.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let refused = super::open(&fifo, false).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
        assert!(super::open(&fifo, true).is_err());
        std::thread::sleep(std::time::Duration::from_millis(300));
        let was_released = released.load(Ordering::SeqCst);
        if !was_released {
            drop(std::fs::File::open(&fifo));
        }
        writer.join().unwrap();
        assert!(!was_released, "the FIFO was opened");

        std::fs::write(top.join("plain.txt"), "plain\n").unwrap();
        assert!(super::open(&top.join("plain.txt"), false).is_ok());
        assert!(super::open(&top, true).is_ok());
    }

    #[test]
    fn h94_01_hardlinked_regular_files_are_refused() {
        let directory = tempfile::tempdir().unwrap();
        let top = directory.path().canonicalize().unwrap();
        let solo = top.join("solo.txt");
        std::fs::write(&solo, "solo\n").unwrap();
        assert!(super::open(&solo, false).is_ok());
        assert!(super::open(&top, true).is_ok());

        let original = top.join("orig.txt");
        let alias = top.join("alias.txt");
        std::fs::write(&original, "secret\n").unwrap();
        std::fs::hard_link(&original, &alias).unwrap();

        let err_orig = super::open(&original, false).unwrap_err();
        assert_eq!(err_orig.kind(), std::io::ErrorKind::InvalidInput);
        let err_alias = super::open(&alias, false).unwrap_err();
        assert_eq!(err_alias.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn immutable_root_owned_multicall_system_binary_opens() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let user_file = dir.path().join("u.bin");
        std::fs::write(&user_file, "x").unwrap();
        let user_meta = std::fs::metadata(&user_file).unwrap();
        assert!(!super::is_immutable_system_binary(
            std::path::Path::new("/usr/bin/fake"),
            &user_meta
        ));
        assert!(!super::is_immutable_system_binary(&user_file, &user_meta));

        for candidate in [
            "/usr/bin/realpath",
            "/usr/lib/git-core/git",
            "/usr/bin/git",
            "/bin/busybox",
        ] {
            let Ok(canon) = std::fs::canonicalize(candidate) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(&canon) else {
                continue;
            };
            if meta.is_file() && meta.uid() == 0 && (meta.mode() & 0o022) == 0 && meta.nlink() > 1 {
                assert!(super::open(&canon, false).is_ok());
            }
        }
    }
}
