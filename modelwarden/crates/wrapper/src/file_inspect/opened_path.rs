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
pub(crate) fn open(canonical: &Path, directory: bool) -> io::Result<File> {
    windows::open(canonical, directory)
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
}
