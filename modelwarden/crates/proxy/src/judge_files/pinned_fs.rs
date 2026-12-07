//! Cross-platform fd-pinned filesystem helpers for `judge_files` auxiliary reads
//! (Bugs 5, 7, 13).
//!
//! Every file or directory read routes through [`mw_wrapper::open_pinned`] so
//! swapped symlinks/reparse points and FIFOs/devices are rejected on the opened
//! kernel handle before any bytes are consumed.

use std::fs::{File, Metadata};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Open a regular file at `path` through component-pinned `mw_wrapper::open_pinned`
/// without blocking on FIFOs/devices or following swapped symlinks.
///
/// When `allow_leaf_symlink` is `false`, a leaf symlink is rejected before
/// canonicalizing. When `true`, pre-existing symlinks (such as Stow/Nix
/// `~/.gitconfig`) are resolved once and their canonical target is opened via
/// `open_pinned`.
pub(super) fn open_regular_pinned(
    path: &Path,
    allow_leaf_symlink: bool,
) -> io::Result<(PathBuf, File, Metadata)> {
    if !allow_leaf_symlink {
        let link_meta = std::fs::symlink_metadata(path)?;
        if !link_meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "path is a symlink or not a regular file",
            ));
        }
    }
    let canonical = std::fs::canonicalize(path)?;
    let file = mw_wrapper::open_pinned(&canonical, false)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "opened handle is not a regular file",
        ));
    }
    Ok((canonical, file, meta))
}

/// Read at most `max_bytes` bytes from a regular file through `open_regular_pinned`.
/// Returns `None` if the file is missing, unreadable, a non-regular file, or
/// exceeds `max_bytes`.
pub(super) fn read_bytes_pinned(
    path: &Path,
    max_bytes: u64,
    allow_leaf_symlink: bool,
) -> Option<(PathBuf, Metadata, Vec<u8>)> {
    let (canonical, file, meta) = open_regular_pinned(path, allow_leaf_symlink).ok()?;
    if meta.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > max_bytes {
        return None;
    }
    Some((canonical, meta, bytes))
}

/// Read UTF-8 text up to `max_bytes` bytes through `open_regular_pinned`.
pub(super) fn read_string_pinned(
    path: &Path,
    max_bytes: u64,
    allow_leaf_symlink: bool,
) -> Option<(PathBuf, Metadata, String)> {
    let (canonical, meta, bytes) = read_bytes_pinned(path, max_bytes, allow_leaf_symlink)?;
    let text = String::from_utf8(bytes).ok()?;
    Some((canonical, meta, text))
}

/// Whether the regular file at `path` starts with `#!` (first two bytes read
/// via component-pinned `open_pinned` without following a final link or
/// blocking on a FIFO; Bug 7).
#[cfg(unix)]
pub(super) fn starts_with_shebang(path: &Path) -> bool {
    let Ok((_, mut file, _)) = open_regular_pinned(path, false) else {
        return false;
    };
    let mut two = [0u8; 2];
    file.read_exact(&mut two).is_ok() && &two == b"#!"
}

/// Whether `path` is an existing directory, checked without following a
/// swapped symlink on the leaf (Bug 7).
pub(super) fn is_existing_dir_no_follow(path: &Path) -> bool {
    let Ok(link_meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !link_meta.file_type().is_dir() {
        return false;
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    mw_wrapper::open_pinned(&canonical, true).is_ok()
}

/// Read the `Metadata` of an existing directory through a pinned handle
/// without following a leaf symlink (Bug 7).
#[cfg(unix)]
pub(super) fn dir_metadata_pinned(path: &Path) -> Option<Metadata> {
    let link_meta = std::fs::symlink_metadata(path).ok()?;
    if !link_meta.file_type().is_dir() {
        return None;
    }
    let canonical = std::fs::canonicalize(path).ok()?;
    let file = mw_wrapper::open_pinned(&canonical, true).ok()?;
    let meta = file.metadata().ok()?;
    meta.is_dir().then_some(meta)
}
