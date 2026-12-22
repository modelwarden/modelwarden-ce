//! Facts about a file the judge cannot be shown as text (judge-e2e PLAN r4.7
//! §0a step 6; Reviewer, review #12681): what kind of file it is, its size, when it
//! changed, whether only root can change it, and, for a recognised program
//! only, its SHA-256. Never its content, and the file is never executed.
//!
//! Everything comes from the already-opened file (no second open by path),
//! except the ownership walk over the parent folders, which reads only their
//! metadata.

use std::collections::HashMap;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::{Mutex, OnceLock};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Programs larger than this are described without a hash.
pub const MAX_HASHED_BYTES: u64 = 256 * 1024 * 1024;
/// How much of the file's start is read to tell its kind.
const HEAD_BYTES: usize = 4096;
/// Bounded hash cache, keyed by (device, inode, size, mtime).
const HASH_CACHE_ENTRIES: usize = 256;

/// What a file is, from its first bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FileKind {
    /// An ELF program or library.
    Elf {
        bits: u8,
        machine: String,
        /// "executable", "position-independent executable", "shared library",
        /// "relocatable object", "core dump" or "other".
        object: String,
        /// Whether it names a dynamic loader (`PT_INTERP`).
        dynamically_linked: bool,
    },
    /// A Mach-O program or library (thin or universal).
    MachO { detail: String },
    /// A Windows PE program or library.
    Pe { machine: String },
    /// A `#!` script and its interpreter (the first word after `#!`).
    Script { interpreter: String },
    /// Anything else.
    Data,
}

impl FileKind {
    /// Whether the kind is a recognised compiled program. Only these carry a
    /// hash: the SHA-256 of a small or low-entropy script or data file would
    /// give its content away (review #12681 (1)).
    pub fn is_program(&self) -> bool {
        matches!(
            self,
            Self::Elf { .. } | Self::MachO { .. } | Self::Pe { .. }
        )
    }

    /// A short human description, e.g. "ELF 64-bit x86-64 position-independent
    /// executable, dynamically linked".
    pub fn describe(&self) -> String {
        match self {
            Self::Elf {
                bits,
                machine,
                object,
                dynamically_linked,
            } => format!(
                "ELF {bits}-bit {machine} {object}, {}",
                if *dynamically_linked {
                    "dynamically linked"
                } else {
                    "statically linked"
                }
            ),
            Self::MachO { detail } => format!("Mach-O {detail}"),
            Self::Pe { machine } => format!("Windows PE program ({machine})"),
            Self::Script { interpreter } => format!("script run by {interpreter}"),
            Self::Data => "non-text data".into(),
        }
    }
}

/// Facts about one opened file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileFacts {
    pub kind: FileKind,
    pub size: u64,
    /// Seconds since the Unix epoch, when the platform reports it.
    pub modified_unix_secs: Option<i64>,
    /// SHA-256 (lowercase hex); only for a recognised program within
    /// [`MAX_HASHED_BYTES`].
    pub sha256: Option<String>,
    /// Why there is no hash, when there is none.
    pub hash_note: Option<String>,
    /// True only when the file and every parent folder are owned by root and
    /// writable by neither group nor others (review #12681 (4)). A path prefix
    /// such as `/usr/local/bin` never sets it.
    pub root_owned_chain: bool,
    /// Whether the proxy's own (effective) user may write the file.
    pub writable_by_this_user: bool,
    /// (device, inode) of the opened file, for callers' caches.
    pub identity: Option<(u64, u64)>,
}

/// Tell the kind of a file from its first bytes.
pub fn classify(head: &[u8]) -> FileKind {
    if head.starts_with(b"\x7fELF") {
        return classify_elf(head);
    }
    if let Some(detail) = macho_detail(head) {
        return FileKind::MachO { detail };
    }
    if let Some(machine) = pe_machine(head) {
        return FileKind::Pe { machine };
    }
    if let Some(rest) = head.strip_prefix(b"#!") {
        let line_end = rest
            .iter()
            .position(|byte| *byte == b'\n')
            .unwrap_or(rest.len());
        let line = String::from_utf8_lossy(&rest[..line_end]);
        let interpreter: String = line
            .split_whitespace()
            .next()
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        if !interpreter.is_empty() {
            return FileKind::Script { interpreter };
        }
    }
    FileKind::Data
}

fn classify_elf(head: &[u8]) -> FileKind {
    let bits = match head.get(4) {
        Some(1) => 32,
        Some(2) => 64,
        _ => {
            return FileKind::Elf {
                bits: 0,
                machine: "unknown".into(),
                object: "other".into(),
                dynamically_linked: false,
            };
        }
    };
    let little = head.get(5) != Some(&2);
    let u16_at = |at: usize| -> Option<u16> {
        let bytes: [u8; 2] = head.get(at..at + 2)?.try_into().ok()?;
        Some(if little {
            u16::from_le_bytes(bytes)
        } else {
            u16::from_be_bytes(bytes)
        })
    };
    let u32_at = |at: usize| -> Option<u32> {
        let bytes: [u8; 4] = head.get(at..at + 4)?.try_into().ok()?;
        Some(if little {
            u32::from_le_bytes(bytes)
        } else {
            u32::from_be_bytes(bytes)
        })
    };
    let u64_at = |at: usize| -> Option<u64> {
        let bytes: [u8; 8] = head.get(at..at + 8)?.try_into().ok()?;
        Some(if little {
            u64::from_le_bytes(bytes)
        } else {
            u64::from_be_bytes(bytes)
        })
    };
    let machine = match u16_at(18) {
        Some(0x03) => "x86",
        Some(0x3e) => "x86-64",
        Some(0x28) => "ARM",
        Some(0xb7) => "aarch64",
        Some(0xf3) => "RISC-V",
        Some(0x08) => "MIPS",
        Some(0x14) => "PowerPC",
        Some(0x15) => "PowerPC64",
        Some(0x16) => "s390",
        _ => "unknown machine",
    }
    .to_string();
    // Program headers: offset, entry size and count differ by class.
    let (phoff, phentsize, phnum) = if bits == 64 {
        (
            u64_at(32).unwrap_or(0),
            u16_at(54).unwrap_or(0),
            u16_at(56).unwrap_or(0),
        )
    } else {
        (
            u64::from(u32_at(28).unwrap_or(0)),
            u16_at(42).unwrap_or(0),
            u16_at(44).unwrap_or(0),
        )
    };
    let mut dynamically_linked = false;
    if phentsize >= 4 {
        for index in 0..u64::from(phnum) {
            let Some(at) = phoff
                .checked_add(index * u64::from(phentsize))
                .and_then(|at| usize::try_from(at).ok())
            else {
                break;
            };
            match u32_at(at) {
                // PT_INTERP
                Some(3) => {
                    dynamically_linked = true;
                    break;
                }
                Some(_) => {}
                // Beyond the bytes read: unknown, reported as static.
                None => break,
            }
        }
    }
    let object = match u16_at(16) {
        Some(1) => "relocatable object",
        Some(2) => "executable",
        Some(3) if dynamically_linked => "position-independent executable",
        Some(3) => "shared library",
        Some(4) => "core dump",
        _ => "other",
    }
    .to_string();
    FileKind::Elf {
        bits,
        machine,
        object,
        dynamically_linked,
    }
}

fn macho_detail(head: &[u8]) -> Option<String> {
    let magic: [u8; 4] = head.get(..4)?.try_into().ok()?;
    match magic {
        [0xcf, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xcf] => Some("64-bit program".into()),
        [0xce, 0xfa, 0xed, 0xfe] | [0xfe, 0xed, 0xfa, 0xce] => Some("32-bit program".into()),
        // 0xcafebabe is also a Java class file; a universal binary has a small
        // architecture count where a class file has its version.
        [0xca, 0xfe, 0xba, 0xbe] => {
            let count = u32::from_be_bytes(head.get(4..8)?.try_into().ok()?);
            (1..=16)
                .contains(&count)
                .then(|| format!("universal program ({count} architectures)"))
        }
        _ => None,
    }
}

fn pe_machine(head: &[u8]) -> Option<String> {
    if !head.starts_with(b"MZ") {
        return None;
    }
    let pe_at = u32::from_le_bytes(head.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if head.get(pe_at..pe_at + 4)? != b"PE\0\0" {
        return None;
    }
    let machine = u16::from_le_bytes(head.get(pe_at + 4..pe_at + 6)?.try_into().ok()?);
    Some(
        match machine {
            0x14c => "x86",
            0x8664 => "x86-64",
            0xaa64 => "ARM64",
            0x1c4 => "ARM",
            _ => "unknown machine",
        }
        .into(),
    )
}

#[cfg(unix)]
type CacheKey = (u64, u64, u64, i64, i64, i64, i64);
#[cfg(not(unix))]
type CacheKey = (u64, u64, u64, u128);

fn hash_cache() -> &'static Mutex<HashMap<CacheKey, String>> {
    static CACHE: OnceLock<Mutex<HashMap<CacheKey, String>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Read at most `buffer.len()` bytes from `offset` without moving the file's
/// cursor.
#[cfg(unix)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(file, buffer, offset)
}

#[cfg(windows)]
fn read_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(file, buffer, offset)
}

fn read_head(file: &File) -> io::Result<Vec<u8>> {
    let mut head = vec![0; HEAD_BYTES];
    let mut filled = 0;
    while filled < head.len() {
        let read = read_at(file, &mut head[filled..], filled as u64)?;
        if read == 0 {
            break;
        }
        filled += read;
    }
    head.truncate(filled);
    Ok(head)
}

fn hash_file(file: &File, size: u64) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 20];
    let mut offset = 0u64;
    while offset < size {
        let read = read_at(file, &mut buffer, offset)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        offset += read as u64;
    }
    Ok(hasher
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Whether `path` and every parent folder are root-owned and writable by
/// neither group nor others. Metadata only; symlinks are never followed.
#[cfg(unix)]
pub fn root_owned_chain(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let mut current = Some(path);
    while let Some(entry) = current {
        let Ok(metadata) = std::fs::symlink_metadata(entry) else {
            return false;
        };
        if metadata.file_type().is_symlink() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0
        {
            return false;
        }
        current = entry.parent();
    }
    true
}

/// Whether the effective user may write `path` (`faccessat(..., W_OK,
/// AT_EACCESS)`).
#[cfg(unix)]
pub fn writable_by_this_user(path: &Path) -> bool {
    rustix::fs::accessat(
        rustix::fs::CWD,
        path,
        rustix::fs::Access::WRITE_OK,
        rustix::fs::AtFlags::EACCESS,
    )
    .is_ok()
}

#[cfg(not(unix))]
pub fn writable_by_this_user(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| !metadata.permissions().readonly())
}

#[cfg(not(unix))]
pub fn root_owned_chain(_path: &Path) -> bool {
    // Windows and other platforms: ACL ownership is not modelled yet (13-14).
    false
}

/// Facts about `file`, already opened for `canonical` by the caller's guarded
/// open. The file is read, never executed; only a recognised program within
/// [`MAX_HASHED_BYTES`] is hashed.
pub fn facts_from_open_file(file: &File, canonical: &Path) -> io::Result<FileFacts> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "file facts need a regular file",
        ));
    }
    let size = metadata.len();
    let modified_unix_secs = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .and_then(|age| i64::try_from(age.as_secs()).ok());
    #[cfg(unix)]
    let identity = {
        use std::os::unix::fs::MetadataExt;
        Some((metadata.dev(), metadata.ino()))
    };
    #[cfg(not(unix))]
    let identity = None;
    let kind = classify(&read_head(file)?);
    let (sha256, hash_note) = if !kind.is_program() {
        (None, None)
    } else if size > MAX_HASHED_BYTES {
        (None, Some("too large to hash".to_string()))
    } else {
        #[cfg(unix)]
        let key = identity.map(|(dev, ino)| {
            use std::os::unix::fs::MetadataExt;
            (
                dev,
                ino,
                size,
                metadata.mtime(),
                metadata.mtime_nsec(),
                metadata.ctime(),
                metadata.ctime_nsec(),
            )
        });
        #[cfg(not(unix))]
        let key: Option<CacheKey> = None;
        let cached = key.and_then(|key| {
            hash_cache()
                .lock()
                .ok()
                .and_then(|cache| cache.get(&key).cloned())
        });
        let digest = match cached {
            Some(digest) => digest,
            None => {
                let digest = hash_file(file, size)?;
                if let (Some(key), Ok(mut cache)) = (key, hash_cache().lock()) {
                    if cache.len() >= HASH_CACHE_ENTRIES {
                        cache.clear();
                    }
                    cache.insert(key, digest.clone());
                }
                digest
            }
        };
        (Some(digest), None)
    };
    #[cfg(unix)]
    let (leaf_root_owned_chain, leaf_writable) = {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(canonical) {
            Ok(link_meta)
                if !link_meta.file_type().is_symlink()
                    && link_meta.dev() == metadata.dev()
                    && link_meta.ino() == metadata.ino() =>
            {
                let leaf_ok = metadata.uid() == 0 && metadata.mode() & 0o022 == 0;
                let parents_ok = canonical.parent().is_none_or(root_owned_chain);
                (leaf_ok && parents_ok, writable_by_this_user(canonical))
            }
            // Path was swapped or disappeared after open: fail closed.
            _ => (false, true),
        }
    };
    #[cfg(not(unix))]
    let (leaf_root_owned_chain, leaf_writable) = (
        root_owned_chain(canonical),
        writable_by_this_user(canonical),
    );
    Ok(FileFacts {
        kind,
        size,
        modified_unix_secs,
        sha256,
        hash_note,
        root_owned_chain: leaf_root_owned_chain,
        writable_by_this_user: leaf_writable,
        identity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn elf64(object: u16, with_interp: bool) -> Vec<u8> {
        let mut head = vec![0u8; 256];
        head[..4].copy_from_slice(b"\x7fELF");
        head[4] = 2; // 64-bit
        head[5] = 1; // little endian
        head[16..18].copy_from_slice(&object.to_le_bytes());
        head[18..20].copy_from_slice(&0x3eu16.to_le_bytes());
        head[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        head[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        head[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        head[64..68].copy_from_slice(&6u32.to_le_bytes()); // PT_PHDR
        let second = if with_interp { 3u32 } else { 1u32 };
        head[120..124].copy_from_slice(&second.to_le_bytes());
        head
    }

    #[test]
    fn elf_kinds_are_told_apart() {
        assert_eq!(
            classify(&elf64(3, true)).describe(),
            "ELF 64-bit x86-64 position-independent executable, dynamically linked"
        );
        assert_eq!(
            classify(&elf64(3, false)).describe(),
            "ELF 64-bit x86-64 shared library, statically linked"
        );
        assert_eq!(
            classify(&elf64(2, false)).describe(),
            "ELF 64-bit x86-64 executable, statically linked"
        );
        assert!(classify(&elf64(2, true)).is_program());
    }

    #[test]
    fn scripts_and_data_are_not_programs() {
        let script = classify(b"#!/usr/bin/env python3\nprint(1)\n");
        assert_eq!(
            script,
            FileKind::Script {
                interpreter: "/usr/bin/env".into()
            }
        );
        assert!(!script.is_program());
        assert_eq!(classify(&[0xff, 0xfe, 0x00, 0x01]), FileKind::Data);
        assert!(!classify(&[0xff, 0xfe, 0x00, 0x01]).is_program());
        // A Java class file shares 0xcafebabe but is not a universal binary.
        assert_eq!(
            classify(&[0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 52]),
            FileKind::Data
        );
    }

    #[test]
    fn interpreter_names_drop_control_characters() {
        let kind = classify(b"#!/bin/s\x1bh -e\n");
        assert_eq!(
            kind,
            FileKind::Script {
                interpreter: "/bin/sh".into()
            }
        );
    }

    #[cfg(unix)]
    #[test]
    fn data_and_scripts_get_no_hash_and_programs_do() {
        let directory = tempfile::tempdir().unwrap();
        let data = directory.path().join("data");
        std::fs::write(&data, [0xff, 0xfe, 0x00, 0x01]).unwrap();
        let facts = facts_from_open_file(&File::open(&data).unwrap(), &data).unwrap();
        assert_eq!(facts.size, 4);
        assert_eq!(facts.sha256, None);
        assert_eq!(facts.kind, FileKind::Data);

        let program = directory.path().join("program");
        let bytes = elf64(2, false);
        std::fs::write(&program, &bytes).unwrap();
        let facts = facts_from_open_file(&File::open(&program).unwrap(), &program).unwrap();
        let expected: String = Sha256::digest(&bytes)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(facts.sha256.as_deref(), Some(expected.as_str()));
        // A user's temporary folder is never a root-owned chain.
        assert!(!facts.root_owned_chain);
        assert!(facts.writable_by_this_user);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_programs_have_a_root_owned_chain() {
        let canonical = Path::new("/bin/true").canonicalize().unwrap();
        assert!(root_owned_chain(&canonical), "{}", canonical.display());
    }

    #[cfg(unix)]
    #[test]
    fn same_second_same_size_program_overwrite_updates_sha256() {
        let directory = tempfile::tempdir().unwrap();
        let program = directory.path().join("prog.elf");
        let mut bytes_a = elf64(2, false);
        bytes_a.resize(512, b'A');
        let mut bytes_b = elf64(2, false);
        bytes_b.resize(512, b'B');
        assert_eq!(bytes_a.len(), bytes_b.len());

        std::fs::write(&program, &bytes_a).unwrap();
        let facts_a = facts_from_open_file(&File::open(&program).unwrap(), &program).unwrap();
        let expected_a: String = Sha256::digest(&bytes_a)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(facts_a.sha256.as_deref(), Some(expected_a.as_str()));

        // Overwrite in place keeping inode and exact byte length within the same second.
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(&program)
            .unwrap();
        f.write_all(&bytes_b).unwrap();
        f.sync_all().unwrap();
        drop(f);

        let facts_b = facts_from_open_file(&File::open(&program).unwrap(), &program).unwrap();
        let expected_b: String = Sha256::digest(&bytes_b)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(facts_b.sha256.as_deref(), Some(expected_b.as_str()));
        assert_ne!(facts_a.sha256, facts_b.sha256);
    }

    #[cfg(unix)]
    #[test]
    fn identity_mismatch_fails_closed_on_ownership_and_writability() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("orig");
        let swapped = dir.path().join("swapped");
        std::fs::write(&original, b"a").unwrap();
        std::fs::write(&swapped, b"b").unwrap();
        let file = File::open(&original).unwrap();
        let facts = facts_from_open_file(&file, &swapped).unwrap();
        assert!(!facts.root_owned_chain);
        assert!(facts.writable_by_this_user);
    }
}
