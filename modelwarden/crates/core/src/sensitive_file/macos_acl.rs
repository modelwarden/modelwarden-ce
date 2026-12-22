//! Descriptor-derived Darwin ACL facts and a narrow ancestor/shared-path policy.
//!
//! This does not replace the strict protected-file or private-directory policy.
//! A parsed export is facts, not proof that a pathname still names that object;
//! callers retain their file and ancestry handles and revalidate placement.

use std::{fs::File, io};

const MAGIC: u32 = 0x012c_c16d;
const HEADER_BYTES: usize = 44;
const ENTRY_BYTES: usize = 24;
const MAX_ENTRIES: usize = 128;
const MAX_EXPORT_BYTES: usize = HEADER_BYTES + MAX_ENTRIES * ENTRY_BYTES;
const DEFER_INHERIT: u32 = 1 << 16;
const NO_INHERIT: u32 = 1 << 17;
const INHERITED: u32 = 1 << 4;
const FILE_INHERIT: u32 = 1 << 5;
const DIRECTORY_INHERIT: u32 = 1 << 6;
const LIMIT_INHERIT: u32 = 1 << 7;
const ONLY_INHERIT: u32 = 1 << 8;
const INHERIT_FLAGS: u32 = FILE_INHERIT | DIRECTORY_INHERIT;
const KNOWN_ENTRY_FLAGS: u32 = 0xf | INHERITED | INHERIT_FLAGS | LIMIT_INHERIT | ONLY_INHERIT;
// Apple XNU `<sys/kauth.h>` / `<sys/acl.h>` vnode authorization rights.
// Note that `KAUTH_VNODE_READ_DATA` starts at bit 1 (bit 0 is unused in XNU),
// so the mutation rights occupy bits {2, 4, 5, 6, 8, 10, 12, 13} exactly
// (refuting R43-A3's off-by-one hypothesis).
const KAUTH_VNODE_READ_DATA: u32 = 1 << 1;
const KAUTH_VNODE_WRITE_DATA: u32 = 1 << 2;
const KAUTH_VNODE_EXECUTE: u32 = 1 << 3;
const KAUTH_VNODE_DELETE: u32 = 1 << 4;
const KAUTH_VNODE_APPEND_DATA: u32 = 1 << 5;
const KAUTH_VNODE_DELETE_CHILD: u32 = 1 << 6;
const KAUTH_VNODE_READ_ATTRIBUTES: u32 = 1 << 7;
const KAUTH_VNODE_WRITE_ATTRIBUTES: u32 = 1 << 8;
const KAUTH_VNODE_READ_EXTATTRIBUTES: u32 = 1 << 9;
const KAUTH_VNODE_WRITE_EXTATTRIBUTES: u32 = 1 << 10;
const KAUTH_VNODE_READ_SECURITY: u32 = 1 << 11;
const KAUTH_VNODE_WRITE_SECURITY: u32 = 1 << 12;
const KAUTH_VNODE_TAKE_OWNERSHIP: u32 = 1 << 13;
const KAUTH_VNODE_SYNCHRONIZE: u32 = 1 << 20;

const KNOWN_RIGHTS: u32 = KAUTH_VNODE_READ_DATA
    | KAUTH_VNODE_WRITE_DATA
    | KAUTH_VNODE_EXECUTE
    | KAUTH_VNODE_DELETE
    | KAUTH_VNODE_APPEND_DATA
    | KAUTH_VNODE_DELETE_CHILD
    | KAUTH_VNODE_READ_ATTRIBUTES
    | KAUTH_VNODE_WRITE_ATTRIBUTES
    | KAUTH_VNODE_READ_EXTATTRIBUTES
    | KAUTH_VNODE_WRITE_EXTATTRIBUTES
    | KAUTH_VNODE_READ_SECURITY
    | KAUTH_VNODE_WRITE_SECURITY
    | KAUTH_VNODE_TAKE_OWNERSHIP
    | KAUTH_VNODE_SYNCHRONIZE;
const MUTATION_RIGHTS: u32 = KAUTH_VNODE_WRITE_DATA
    | KAUTH_VNODE_DELETE
    | KAUTH_VNODE_APPEND_DATA
    | KAUTH_VNODE_DELETE_CHILD
    | KAUTH_VNODE_WRITE_ATTRIBUTES
    | KAUTH_VNODE_WRITE_EXTATTRIBUTES
    | KAUTH_VNODE_WRITE_SECURITY
    | KAUTH_VNODE_TAKE_OWNERSHIP;

/// Root-owned shared paths trust only root mutation grants. User ancestors
/// additionally trust grants to the process's actual effective user UUID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MacosAclRole {
    RootShared,
    CurrentUser,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Entry {
    principal: [u8; 16],
    flags: u32,
    rights: u32,
}

/// Exact immutable ACL export and decoded facts from one observation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MacosAclSnapshot {
    bytes: Vec<u8>,
    flags: u32,
    entries: Vec<Entry>,
}

impl MacosAclSnapshot {
    /// Decode Apple's portable **big-endian** acl_copy_ext representation.
    /// Empty bytes mean independently established absence, not a query error.
    /// This pure constructor does not authenticate caller-supplied bytes.
    pub fn from_export_bytes(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() {
            return Ok(Self {
                bytes: Vec::new(),
                flags: 0,
                entries: Vec::new(),
            });
        }
        if bytes.len() < HEADER_BYTES || bytes.len() > MAX_EXPORT_BYTES {
            return Err(invalid("Darwin ACL export exceeds its structural bounds"));
        }
        let word = |offset: usize| -> u32 {
            u32::from_be_bytes(
                bytes[offset..offset + 4]
                    .try_into()
                    .expect("checked ACL field"),
            )
        };
        if word(0) != MAGIC || bytes[4..36].iter().any(|byte| *byte != 0) {
            return Err(invalid("Darwin ACL export has an unknown header"));
        }
        let count = word(36) as usize;
        if count > MAX_ENTRIES || bytes.len() != HEADER_BYTES + count * ENTRY_BYTES {
            return Err(invalid(
                "Darwin ACL export entry count or exact size is invalid",
            ));
        }
        let flags = word(40);
        if flags & !(DEFER_INHERIT | NO_INHERIT) != 0 {
            return Err(invalid(
                "Darwin ACL has unknown or filesystem-private flags",
            ));
        }
        let mut entries = Vec::with_capacity(count);
        for index in 0..count {
            let offset = HEADER_BYTES + index * ENTRY_BYTES;
            let principal: [u8; 16] = bytes[offset..offset + 16].try_into().expect("checked UUID");
            let entry_flags = word(offset + 16);
            let rights = word(offset + 20);
            if principal == [0; 16]
                || entry_flags & !KNOWN_ENTRY_FLAGS != 0
                || !matches!(entry_flags & 0xf, 1 | 2)
                || rights & !KNOWN_RIGHTS != 0
            {
                return Err(invalid(
                    "Darwin ACL entry has an unknown principal, kind, flags, or rights",
                ));
            }
            if entry_flags & (LIMIT_INHERIT | ONLY_INHERIT) != 0 && entry_flags & INHERIT_FLAGS == 0
            {
                return Err(invalid(
                    "Darwin ACL inheritance flags have no inheritance target",
                ));
            }
            entries.push(Entry {
                principal,
                flags: entry_flags,
                rights,
            });
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            flags,
            entries,
        })
    }

    /// Read the actual live descriptor, export a bounded independent ACL copy,
    /// check every native result, and bracket the query with object metadata.
    pub fn query_fd(file: &File) -> io::Result<Self> {
        #[cfg(target_os = "macos")]
        {
            match Self::query_fd_observed(file)? {
                AclQueryObservation::Stable { snapshot, .. } => Ok(snapshot),
                AclQueryObservation::MetadataChanged {
                    facts, acl_present, ..
                } => Err(metadata_changed_error(&facts, acl_present)),
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = file;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "Darwin ACL query requires macOS",
            ))
        }
    }

    /// Query one descriptor while retaining typed metadata-drift facts for the
    /// narrow ancestor-directory caller. The ordinary `query_fd` API maps the
    /// changed branch back to its existing fail-closed `io::Error`; callers
    /// that need a bounded retry must inspect this enum instead of parsing an
    /// error string.
    #[cfg(target_os = "macos")]
    pub(crate) fn query_fd_observed(file: &File) -> io::Result<AclQueryObservation> {
        query_acquired_observed(&mut native::NativeQuery { file }, || native::identity(file))
    }

    /// Bytes remain exact for fingerprints, including explicit empty ACLs.
    pub fn security_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn is_present(&self) -> bool {
        !self.bytes.is_empty()
    }

    pub fn entry_count(&self) -> usize {
        self.entries.len()
    }

    /// Deny entries and read/search-only grants are harmless to this mutation
    /// boundary. Foreign mutation grants fail even when inherit-only or masked
    /// by a preceding deny. Owner/mode/type checks remain the caller's duty.
    pub fn validate_role(&self, role: MacosAclRole) -> io::Result<()> {
        if self.flags & DEFER_INHERIT != 0 {
            return Err(denied("Darwin ACL defers inheritance until a later rename"));
        }
        if !self
            .entries
            .iter()
            .any(|entry| entry.flags & 0xf == 1 && entry.rights & MUTATION_RIGHTS != 0)
        {
            return Ok(());
        }
        let trusted = trusted_principals(role)?;
        self.validate_trusted(&trusted)
    }

    fn validate_trusted(&self, trusted: &TrustedPrincipals) -> io::Result<()> {
        if self.flags & DEFER_INHERIT != 0 {
            return Err(denied("Darwin ACL defers inheritance until a later rename"));
        }
        for entry in &self.entries {
            if entry.flags & 0xf == 1
                && entry.rights & MUTATION_RIGHTS != 0
                && entry.principal != trusted.root
                && Some(entry.principal) != trusted.current_user
            {
                return Err(denied(
                    "Darwin ACL permits foreign mutation of this path or inherited children",
                ));
            }
        }
        Ok(())
    }
}

struct TrustedPrincipals {
    root: [u8; 16],
    current_user: Option<[u8; 16]>,
}

fn trusted_principals(role: MacosAclRole) -> io::Result<TrustedPrincipals> {
    #[cfg(target_os = "macos")]
    {
        let root = native::user_uuid(0)?;
        let current_user = if role == MacosAclRole::CurrentUser {
            // SAFETY: geteuid reads the actual process credential.
            Some(native::user_uuid(unsafe { libc::geteuid() })?)
        } else {
            None
        };
        Ok(TrustedPrincipals { root, current_user })
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = role;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "Darwin principal validation requires macOS",
        ))
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn metadata_changed_error(facts: &IdentityChangeFacts, acl_present: bool) -> io::Error {
    let operation = if acl_present {
        "complete"
    } else {
        "not_applicable"
    };
    denied(&format!(
        "Darwin ACL object metadata changed during query ({}; acquire=complete; copy={operation}; release={operation})",
        facts.describe()
    ))
}

// Private acquisition boundary: production uses only NativeQuery. Portable
// tests exercise the same allocation/free/error ordering without Darwin APIs.
#[cfg(any(target_os = "macos", all(test, unix)))]
trait AclQuery {
    type Allocation;
    fn acquire(&mut self) -> io::Result<Option<Self::Allocation>>;
    fn size(&mut self, acl: &Self::Allocation) -> io::Result<usize>;
    fn copy(&mut self, acl: &Self::Allocation, storage: &mut [u32]) -> io::Result<usize>;
    fn release(&mut self, acl: Self::Allocation) -> io::Result<()>;
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn absent_acl_or_error<T>(error: io::Error) -> io::Result<Option<T>> {
    if error.raw_os_error() == Some(libc::ENOENT) {
        Ok(None)
    } else {
        Err(error)
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn acquire_snapshot<Q: AclQuery>(query: &mut Q) -> io::Result<(MacosAclSnapshot, bool)> {
    let mut acl_present = false;
    let result = match query.acquire()? {
        None => MacosAclSnapshot::from_export_bytes(&[]),
        Some(acl) => {
            acl_present = true;
            let result = (|| {
                let size = query.size(&acl)?;
                if !(HEADER_BYTES..=MAX_EXPORT_BYTES).contains(&size)
                    || !(size - HEADER_BYTES).is_multiple_of(ENTRY_BYTES)
                {
                    return Err(invalid("Darwin native ACL allocation size is invalid"));
                }
                let mut storage = vec![0u32; size / 4];
                if query.copy(&acl, &mut storage)? != size {
                    return Err(invalid("Darwin ACL export returned a different size"));
                }
                // SAFETY: initialized u32 storage has exactly size bytes;
                // viewing bytes is valid for every possible u32 value.
                let bytes =
                    unsafe { std::slice::from_raw_parts(storage.as_ptr().cast::<u8>(), size) };
                MacosAclSnapshot::from_export_bytes(bytes)
            })();
            // Never retry an ambiguous native free and never erase a primary.
            match (result, query.release(acl)) {
                (Err(primary), Err(secondary)) => Err(io::Error::new(
                    primary.kind(),
                    format!("{primary}; Darwin ACL release also failed: {secondary}"),
                )),
                (Err(primary), Ok(())) => Err(primary),
                (Ok(_), Err(error)) => Err(io::Error::new(
                    error.kind(),
                    format!("Darwin ACL release failed: {error}"),
                )),
                (Ok(facts), Ok(())) => Ok(facts),
            }
        }
    }?;
    Ok((result, acl_present))
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) type MetadataIdentity = (u64, u64, u32, u32, u32, u64, u64, i64, i64);

#[cfg(any(target_os = "macos", all(test, unix)))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct IdentityChangeFacts {
    before: MetadataIdentity,
    after: MetadataIdentity,
}

#[cfg(any(target_os = "macos", all(test, unix)))]
impl IdentityChangeFacts {
    pub(crate) fn new(before: MetadataIdentity, after: MetadataIdentity) -> Self {
        Self { before, after }
    }

    /// Retry only directory namespace churn with a forward valid ctime and a
    /// changed entry size or link count. Object identity, owner, group and
    /// mode/type remain immutable; the ancestor validator separately pins
    /// the ACL bytes and requires stable observations within a fixed bound.
    pub(crate) fn is_confirmed_directory_namespace_drift(&self) -> bool {
        object_kind(self.before.4) == "directory"
            && object_kind(self.after.4) == "directory"
            && self.before.0 == self.after.0
            && self.before.1 == self.after.1
            && self.before.2 == self.after.2
            && self.before.3 == self.after.3
            && self.before.4 == self.after.4
            // A child entry can change directory size without changing the
            // subdirectory link count, so either namespace signal is enough.
            && (self.before.5 != self.after.5 || self.before.6 != self.after.6)
            && ctime_is_forward(self.before.7, self.before.8, self.after.7, self.after.8)
    }

    /// Retry, never accept, a directory observation whose ctime moved
    /// forward while device, inode, owner, group and mode stayed the same.
    /// Busy ancestors such as $HOME or the per-user temporary directory
    /// change only ctime through renames, xattr writes, and create/delete
    /// pairs (native Intel macOS 15/26, Azure pipeline 4 runs 31 and 34).
    /// The ancestor validator still accepts only a later stable observation
    /// whose role-valid ACL bytes equal the baseline, within a fixed bound,
    /// so this adds no acceptance path. Namespace churn stays the narrower
    /// [`Self::is_confirmed_directory_namespace_drift`].
    pub(crate) fn is_retryable_forward_directory_drift(&self) -> bool {
        object_kind(self.before.4) == "directory"
            && object_kind(self.after.4) == "directory"
            && self.before.0 == self.after.0
            && self.before.1 == self.after.1
            && self.before.2 == self.after.2
            && self.before.3 == self.after.3
            && self.before.4 == self.after.4
            && ctime_is_forward(self.before.7, self.before.8, self.after.7, self.after.8)
    }

    pub(crate) fn describe(&self) -> String {
        identity_change_detail(&self.before, &self.after)
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn ctime_is_forward(before_sec: i64, before_nsec: i64, after_sec: i64, after_nsec: i64) -> bool {
    const NANOS_PER_SECOND: i64 = 1_000_000_000;
    (0..NANOS_PER_SECOND).contains(&before_nsec)
        && (0..NANOS_PER_SECOND).contains(&after_nsec)
        && (after_sec, after_nsec) > (before_sec, before_nsec)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AclQueryObservation {
    Stable {
        snapshot: MacosAclSnapshot,
        before: MetadataIdentity,
        after: MetadataIdentity,
        acl_present: bool,
    },
    MetadataChanged {
        snapshot: MacosAclSnapshot,
        facts: IdentityChangeFacts,
        before: MetadataIdentity,
        after: MetadataIdentity,
        acl_present: bool,
    },
}

#[cfg(any(target_os = "macos", all(test, unix)))]
impl AclQueryObservation {
    pub(crate) fn before_identity(&self) -> MetadataIdentity {
        match self {
            Self::Stable { before, .. } | Self::MetadataChanged { before, .. } => *before,
        }
    }

    pub(crate) fn after_identity(&self) -> MetadataIdentity {
        match self {
            Self::Stable { after, .. } | Self::MetadataChanged { after, .. } => *after,
        }
    }

    pub(crate) fn snapshot(&self) -> &MacosAclSnapshot {
        match self {
            Self::Stable { snapshot, .. } | Self::MetadataChanged { snapshot, .. } => snapshot,
        }
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn query_acquired_observed<Q: AclQuery>(
    query: &mut Q,
    mut identity: impl FnMut() -> io::Result<MetadataIdentity>,
) -> io::Result<AclQueryObservation> {
    let before = identity()?;
    let (snapshot, acl_present) = acquire_snapshot(query)?;
    let after = identity()?;
    if before != after {
        Ok(AclQueryObservation::MetadataChanged {
            snapshot,
            facts: IdentityChangeFacts::new(before, after),
            before,
            after,
            acl_present,
        })
    } else {
        Ok(AclQueryObservation::Stable {
            snapshot,
            before,
            after,
            acl_present,
        })
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) type ImmutableMetadataIdentity = (u64, u64, u32, u32, u32);

#[cfg(any(target_os = "macos", all(test, unix)))]
pub(crate) fn immutable_identity(identity: &MetadataIdentity) -> ImmutableMetadataIdentity {
    (identity.0, identity.1, identity.2, identity.3, identity.4)
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn object_kind(mode: u32) -> &'static str {
    match mode & 0o170000 {
        0o040000 => "directory",
        0o100000 => "regular",
        0o120000 => "symlink",
        0o010000 => "fifo",
        0o060000 => "block",
        0o020000 => "character",
        0o140000 => "socket",
        _ => "other",
    }
}

#[cfg(any(target_os = "macos", all(test, unix)))]
fn identity_change_detail(before: &MetadataIdentity, after: &MetadataIdentity) -> String {
    let changed_fields: Vec<&str> = [
        (before.0 != after.0, "dev"),
        (before.1 != after.1, "ino"),
        (before.2 != after.2, "uid"),
        (before.3 != after.3, "gid"),
        (before.4 != after.4, "mode"),
        (before.5 != after.5, "nlink"),
        (before.6 != after.6, "size"),
        (before.7 != after.7, "ctime"),
        (before.8 != after.8, "ctime_nsec"),
    ]
    .into_iter()
    .filter_map(|(changed, field)| changed.then_some(field))
    .collect();
    let before_kind = object_kind(before.4);
    let after_kind = object_kind(after.4);
    let object_kind = if before_kind == after_kind {
        before_kind.to_owned()
    } else {
        format!("{before_kind}->{after_kind}")
    };
    format!(
        "object_kind={object_kind};changed_fields={}",
        changed_fields.join(",")
    )
}

#[cfg(target_os = "macos")]
mod native {
    use super::*;
    use std::{
        ffi::{c_int, c_void},
        os::{fd::AsRawFd, unix::fs::MetadataExt},
    };

    unsafe extern "C" {
        fn acl_get_fd_np(fd: c_int, kind: c_int) -> *mut c_void;
        fn acl_size(acl: *mut c_void) -> libc::ssize_t;
        fn acl_copy_ext(
            buffer: *mut c_void,
            acl: *mut c_void,
            size: libc::ssize_t,
        ) -> libc::ssize_t;
        fn acl_free(value: *mut c_void) -> c_int;
        fn mbr_uid_to_uuid(uid: libc::uid_t, uuid: *mut u8) -> c_int;
        fn mbr_uuid_to_id(uuid: *const u8, uid: *mut libc::uid_t, kind: *mut c_int) -> c_int;
    }

    pub(super) fn identity(file: &File) -> io::Result<MetadataIdentity> {
        let metadata = file.metadata()?;
        if metadata.nlink() == 0 {
            return Err(denied("Darwin ACL descriptor refers to an unlinked object"));
        }
        Ok((
            metadata.dev(),
            metadata.ino(),
            metadata.uid(),
            metadata.gid(),
            metadata.mode(),
            metadata.nlink(),
            metadata.size(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        ))
    }

    pub(super) struct NativeQuery<'a> {
        pub(super) file: &'a File,
    }

    impl AclQuery for NativeQuery<'_> {
        type Allocation = *mut c_void;

        fn acquire(&mut self) -> io::Result<Option<Self::Allocation>> {
            // SAFETY: errno is thread-local; reset before this native query.
            unsafe {
                *libc::__error() = 0;
            }
            // SAFETY: the FD is retained; 0x100 is Darwin ACL_TYPE_EXTENDED.
            let acl = unsafe { acl_get_fd_np(self.file.as_raw_fd(), 0x100) };
            if acl.is_null() {
                let error = io::Error::last_os_error();
                // Apple's acl_get_fd_np returns filesec_get_property's ENOENT
                // when the live object's FILESEC_ACL property is absent. Other
                // failures never stand for an empty ACL; metadata is bracketed.
                return absent_acl_or_error(error);
            }
            Ok(Some(acl))
        }

        fn size(&mut self, acl: &Self::Allocation) -> io::Result<usize> {
            // SAFETY: acl is the allocation returned by acl_get_fd_np.
            let size = unsafe { acl_size(*acl) };
            if size == -1 {
                return Err(io::Error::last_os_error());
            }
            usize::try_from(size).map_err(|_| invalid("Darwin ACL size is negative"))
        }

        fn copy(&mut self, acl: &Self::Allocation, storage: &mut [u32]) -> io::Result<usize> {
            let size = std::mem::size_of_val(storage) as libc::ssize_t;
            // SAFETY: the caller bounds size and u32 storage is aligned.
            let copied = unsafe { acl_copy_ext(storage.as_mut_ptr().cast(), *acl, size) };
            if copied == -1 {
                return Err(io::Error::last_os_error());
            }
            usize::try_from(copied).map_err(|_| invalid("Darwin ACL copy size is negative"))
        }

        fn release(&mut self, acl: Self::Allocation) -> io::Result<()> {
            // SAFETY: exactly one free of the valid ACL allocation; never retry an
            // ambiguous release. Capture its result without replacing a primary.
            let freed = unsafe { acl_free(acl) };
            if freed != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        }
    }

    pub(super) fn user_uuid(uid: libc::uid_t) -> io::Result<[u8; 16]> {
        let mut uuid = [0u8; 16];
        // SAFETY: uuid is a writable 16-byte UUID; API returns an errno value.
        let result = unsafe { mbr_uid_to_uuid(uid, uuid.as_mut_ptr()) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        if uuid == [0; 16] {
            return Err(invalid("Darwin user UUID is empty"));
        }
        let mut reverse_uid = u32::MAX;
        let mut kind = -1;
        // SAFETY: native membership outputs are live and writable. ID_TYPE_UID
        // is zero; reverse validation excludes a group or transient foreign ID.
        let result = unsafe { mbr_uuid_to_id(uuid.as_ptr(), &mut reverse_uid, &mut kind) };
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result));
        }
        if kind != 0 || reverse_uid != uid {
            return Err(denied(
                "Darwin trusted user UUID did not map back to its UID",
            ));
        }
        Ok(uuid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn export(flags: u32, entries: &[([u8; 16], u32, u32)]) -> Vec<u8> {
        let mut bytes = vec![0u8; HEADER_BYTES];
        bytes[..4].copy_from_slice(&MAGIC.to_be_bytes());
        bytes[36..40].copy_from_slice(&(entries.len() as u32).to_be_bytes());
        bytes[40..44].copy_from_slice(&flags.to_be_bytes());
        for (uuid, flags, rights) in entries {
            bytes.extend_from_slice(uuid);
            bytes.extend_from_slice(&flags.to_be_bytes());
            bytes.extend_from_slice(&rights.to_be_bytes());
        }
        bytes
    }

    fn policy(bytes: &[u8], user: bool) -> io::Result<()> {
        MacosAclSnapshot::from_export_bytes(bytes)?.validate_trusted(&TrustedPrincipals {
            root: [1; 16],
            current_user: user.then_some([2; 16]),
        })
    }

    #[test]
    fn absent_and_explicit_empty_acl_remain_distinct() {
        let absent = MacosAclSnapshot::from_export_bytes(&[]).unwrap();
        let explicit = MacosAclSnapshot::from_export_bytes(&export(0, &[])).unwrap();
        assert!(!absent.is_present());
        assert!(explicit.is_present());
        assert_ne!(absent.security_bytes(), explicit.security_bytes());
    }

    #[test]
    fn default_everyone_deny_delete_and_foreign_read_acl_are_harmless() {
        let bytes = export(
            0,
            &[
                ([3; 16], 2, 1 << 4),
                ([4; 16], 1, (1 << 1) | (1 << 3) | (1 << 11)),
            ],
        );
        assert!(policy(&bytes, false).is_ok());
        assert!(policy(&bytes, true).is_ok());
    }

    #[test]
    fn every_foreign_mutation_right_is_rejected_individually() {
        for bit in [2, 4, 5, 6, 8, 10, 12, 13] {
            assert_eq!(
                policy(&export(0, &[([3; 16], 1, 1 << bit)]), true)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
        }
    }

    #[test]
    fn preceding_deny_and_inherit_only_never_hide_foreign_mutation() {
        assert!(
            policy(
                &export(
                    0,
                    &[
                        ([3; 16], 2, MUTATION_RIGHTS),
                        ([3; 16], 1 | FILE_INHERIT | ONLY_INHERIT, 1 << 12)
                    ]
                ),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn root_and_user_owner_grants_have_distinct_roles() {
        assert!(policy(&export(0, &[([1; 16], 1, MUTATION_RIGHTS)]), false).is_ok());
        assert!(policy(&export(0, &[([2; 16], 1, MUTATION_RIGHTS)]), true).is_ok());
        assert!(policy(&export(0, &[([2; 16], 1, MUTATION_RIGHTS)]), false).is_err());
    }

    #[test]
    fn harmless_deny_inheritance_is_preserved_byte_for_byte() {
        let bytes = export(
            NO_INHERIT,
            &[(
                [3; 16],
                2 | DIRECTORY_INHERIT | FILE_INHERIT | LIMIT_INHERIT,
                MUTATION_RIGHTS,
            )],
        );
        let facts = MacosAclSnapshot::from_export_bytes(&bytes).unwrap();
        assert_eq!(facts.security_bytes(), bytes);
        assert!(policy(&bytes, true).is_ok());
    }

    #[test]
    fn deferred_or_unknown_global_flags_fail_closed() {
        assert!(policy(&export(DEFER_INHERIT, &[]), true).is_err());
        for bit in [0, 15, 18, 31] {
            assert!(MacosAclSnapshot::from_export_bytes(&export(1 << bit, &[])).is_err());
        }
    }

    #[test]
    fn unknown_kind_flags_rights_or_zero_qualifier_are_not_dropped() {
        for (uuid, flags, rights) in [
            ([3; 16], 3, 1 << 1),
            ([3; 16], 1 | (1 << 9), 1 << 1),
            ([3; 16], 1, 1),
            ([3; 16], 1, 1 << 24),
            ([0; 16], 2, 1 << 4),
        ] {
            assert!(
                MacosAclSnapshot::from_export_bytes(&export(0, &[(uuid, flags, rights)])).is_err()
            );
        }
    }

    #[test]
    fn malformed_inheritance_and_all_truncated_exports_are_rejected() {
        assert!(
            MacosAclSnapshot::from_export_bytes(&export(0, &[([3; 16], 1 | ONLY_INHERIT, 1 << 1)]))
                .is_err()
        );
        let complete = export(0, &[([3; 16], 2, 1 << 4)]);
        for size in 1..complete.len() {
            assert!(MacosAclSnapshot::from_export_bytes(&complete[..size]).is_err());
        }
    }

    #[test]
    fn wrong_magic_nonzero_reserved_header_trailing_and_over_count_fail() {
        let valid = export(0, &[]);
        for index in [0, 4, 20, 36] {
            let mut malformed = valid.clone();
            malformed[index] ^= 1;
            assert!(MacosAclSnapshot::from_export_bytes(&malformed).is_err());
        }
        let mut trailing = valid;
        trailing.push(0);
        assert!(MacosAclSnapshot::from_export_bytes(&trailing).is_err());
        assert!(
            MacosAclSnapshot::from_export_bytes(&export(
                0,
                &vec![([3; 16], 2, 1 << 4); MAX_ENTRIES + 1]
            ))
            .is_err()
        );
    }

    #[test]
    fn byte_change_in_read_only_acl_still_changes_snapshot() {
        let left =
            MacosAclSnapshot::from_export_bytes(&export(0, &[([3; 16], 1, 1 << 1)])).unwrap();
        let right =
            MacosAclSnapshot::from_export_bytes(&export(0, &[([4; 16], 1, 1 << 1)])).unwrap();
        assert_ne!(left, right);
        assert_ne!(left.security_bytes(), right.security_bytes());
    }

    #[cfg(unix)]
    mod acquisition {
        use super::*;
        pub(super) struct FakeQuery {
            bytes: Vec<u8>,
            stage_error: Option<&'static str>,
            free_error: bool,
            absent: bool,
            events: Vec<&'static str>,
        }

        impl FakeQuery {
            pub(super) fn new() -> Self {
                Self {
                    bytes: export(0, &[]),
                    stage_error: None,
                    free_error: false,
                    absent: false,
                    events: Vec::new(),
                }
            }
        }

        fn stable_identity() -> MetadataIdentity {
            (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30)
        }

        impl AclQuery for FakeQuery {
            type Allocation = ();
            fn acquire(&mut self) -> io::Result<Option<()>> {
                self.events.push("acquire");
                if self.stage_error == Some("acquire") {
                    return Err(io::Error::other("query failed"));
                }
                Ok((!self.absent).then_some(()))
            }
            fn size(&mut self, _: &()) -> io::Result<usize> {
                self.events.push("size");
                if self.stage_error == Some("size") {
                    return Err(io::Error::other("size failed"));
                }
                if self.stage_error == Some("bounds") {
                    return Ok(MAX_EXPORT_BYTES + 4);
                }
                Ok(self.bytes.len())
            }
            fn copy(&mut self, _: &(), storage: &mut [u32]) -> io::Result<usize> {
                self.events.push("copy");
                if self.stage_error == Some("copy") {
                    return Err(io::Error::other("copy failed"));
                }
                for (word, bytes) in storage.iter_mut().zip(self.bytes.chunks_exact(4)) {
                    *word = u32::from_ne_bytes(bytes.try_into().unwrap());
                }
                Ok(if self.stage_error == Some("short") {
                    self.bytes.len() - 4
                } else {
                    self.bytes.len()
                })
            }
            fn release(&mut self, _: ()) -> io::Result<()> {
                self.events.push("free");
                if self.free_error {
                    return Err(io::Error::other("free failed"));
                }
                Ok(())
            }
        }

        #[test]
        fn only_explicit_enoent_means_absent_and_native_errors_never_do() {
            assert!(
                absent_acl_or_error::<()>(io::Error::from_raw_os_error(libc::ENOENT))
                    .unwrap()
                    .is_none()
            );
            for code in [0, libc::EACCES, libc::EINVAL, libc::EIO] {
                assert!(absent_acl_or_error::<()>(io::Error::from_raw_os_error(code)).is_err());
            }
            let mut query = FakeQuery::new();
            query.stage_error = Some("acquire");
            assert!(query_acquired_observed(&mut query, || Ok(stable_identity())).is_err());
            assert_eq!(query.events, ["acquire"]);
            let mut absent = FakeQuery::new();
            absent.absent = true;
            let observation =
                query_acquired_observed(&mut absent, || Ok(stable_identity())).unwrap();
            assert!(matches!(
                observation,
                AclQueryObservation::Stable { snapshot, .. } if !snapshot.is_present()
            ));
            assert_eq!(absent.events, ["acquire"]);
        }

        #[test]
        fn allocated_acls_are_freed_once_after_size_copy_bounds_or_parse_failure() {
            for stage in ["size", "bounds", "copy", "short", "parse"] {
                let mut query = FakeQuery::new();
                query.stage_error = Some(stage);
                if stage == "parse" {
                    query.bytes[0] ^= 1;
                }
                assert!(
                    query_acquired_observed(&mut query, || Ok(stable_identity())).is_err(),
                    "{stage}"
                );
                assert_eq!(
                    query
                        .events
                        .iter()
                        .filter(|event| **event == "free")
                        .count(),
                    1
                );
                assert_eq!(query.events.last(), Some(&"free"));
                if matches!(stage, "size" | "bounds") {
                    assert!(!query.events.contains(&"copy"));
                }
            }
        }

        #[test]
        fn free_failure_is_never_success_and_preserves_query_or_parse_primary() {
            for stage in [None, Some("copy"), Some("parse")] {
                let mut query = FakeQuery::new();
                query.stage_error = stage;
                query.free_error = true;
                if stage == Some("parse") {
                    query.bytes[0] ^= 1;
                }
                let error =
                    query_acquired_observed(&mut query, || Ok(stable_identity())).unwrap_err();
                assert!(error.to_string().contains("free failed"));
                if stage == Some("copy") {
                    assert!(error.to_string().contains("copy failed"));
                }
                if stage == Some("parse") {
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData);
                }
                assert_eq!(
                    query
                        .events
                        .iter()
                        .filter(|event| **event == "free")
                        .count(),
                    1
                );
            }
        }

        #[test]
        fn changed_or_failed_postquery_identity_refuses_after_exact_release() {
            for failed in [false, true] {
                let mut query = FakeQuery::new();
                let mut count = 0;
                let result = query_acquired_observed(&mut query, || {
                    count += 1;
                    if count == 2 && failed {
                        return Err(io::Error::other("metadata failed"));
                    }
                    Ok((
                        1,
                        2,
                        1000,
                        1000,
                        0o040700,
                        if count == 1 { 2 } else { 3 },
                        if count == 1 { 10 } else { 11 },
                        20,
                        if count == 1 { 30 } else { 31 },
                    ))
                });
                assert_eq!(count, 2);
                assert_eq!(query.events, ["acquire", "size", "copy", "free"]);
                if failed {
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Other);
                } else {
                    let observation = result.unwrap();
                    let error = match observation {
                        AclQueryObservation::MetadataChanged {
                            facts, acl_present, ..
                        } => metadata_changed_error(&facts, acl_present),
                        AclQueryObservation::Stable { .. } => {
                            panic!("expected typed metadata drift")
                        }
                    };
                    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                    let message = error.to_string();
                    assert!(
                        message
                            .contains("object_kind=directory;changed_fields=nlink,size,ctime_nsec")
                    );
                    assert!(message.contains("acquire=complete; copy=complete; release=complete"));
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn identity_diagnostic_reports_bounded_kind_and_fields() {
        let before: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 11, 21, 31);
        assert_eq!(
            identity_change_detail(&before, &after),
            "object_kind=directory;changed_fields=size,ctime,ctime_nsec"
        );
        let regular_before: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 1, 10, 20, 30);
        let regular_after: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 2, 10, 21, 30);
        assert_eq!(
            identity_change_detail(&regular_before, &regular_after),
            "object_kind=regular;changed_fields=nlink,ctime"
        );
    }

    #[cfg(unix)]
    #[test]
    fn forward_drift_retry_requires_a_directory_with_unchanged_immutable_identity() {
        let before: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let retryable = |after: MetadataIdentity| {
            IdentityChangeFacts::new(before, after).is_retryable_forward_directory_drift()
        };
        assert!(retryable((1, 2, 1000, 1000, 0o040700, 2, 10, 20, 31)));
        assert!(retryable((1, 2, 1000, 1000, 0o040700, 3, 11, 21, 0)));
        // Unchanged or backward ctime is not drift that a retry can explain.
        assert!(!retryable(before));
        assert!(!retryable((1, 2, 1000, 1000, 0o040700, 2, 10, 19, 30)));
        assert!(!retryable((
            1,
            2,
            1000,
            1000,
            0o040700,
            2,
            10,
            20,
            1_000_000_000
        )));
        // Any immutable field change stays an immediate denial.
        for after in [
            (9, 2, 1000, 1000, 0o040700, 2, 10, 21, 30),
            (1, 9, 1000, 1000, 0o040700, 2, 10, 21, 30),
            (1, 2, 0, 1000, 0o040700, 2, 10, 21, 30),
            (1, 2, 1000, 0, 0o040700, 2, 10, 21, 30),
            (1, 2, 1000, 1000, 0o040755, 2, 10, 21, 30),
        ] {
            assert!(!retryable(after), "{after:?}");
        }
        let file_before: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 1, 10, 20, 30);
        let file_after: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 1, 10, 21, 30);
        assert!(
            !IdentityChangeFacts::new(file_before, file_after)
                .is_retryable_forward_directory_drift()
        );
    }

    #[cfg(unix)]
    #[test]
    fn typed_retry_facts_accept_only_confirmed_directory_namespace_drift() {
        let before: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let after: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31);
        assert!(IdentityChangeFacts::new(before, after).is_confirmed_directory_namespace_drift());

        let ctime_second_boundary: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 3, 11, 21, 31);
        assert!(
            IdentityChangeFacts::new(before, ctime_second_boundary)
                .is_confirmed_directory_namespace_drift()
        );

        let file_child_namespace_signal: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 2, 11, 20, 31);
        assert!(
            IdentityChangeFacts::new(before, file_child_namespace_signal)
                .is_confirmed_directory_namespace_drift()
        );

        let ctime_only: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 21, 31);
        assert!(
            !IdentityChangeFacts::new(before, ctime_only).is_confirmed_directory_namespace_drift()
        );
        assert!(
            IdentityChangeFacts::new(before, ctime_only).is_retryable_forward_directory_drift()
        );

        let ctime_boundary_wrap_before: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 999_999_999);
        let ctime_boundary_wrap_after: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 3, 11, 21, 0);
        assert!(
            IdentityChangeFacts::new(ctime_boundary_wrap_before, ctime_boundary_wrap_after)
                .is_confirmed_directory_namespace_drift()
        );

        let ctime_same_nanosecond_next_second: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 3, 11, 21, 30);
        assert!(
            IdentityChangeFacts::new(before, ctime_same_nanosecond_next_second)
                .is_confirmed_directory_namespace_drift()
        );

        let invalid_before_nsec: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, -1);
        assert!(
            !IdentityChangeFacts::new(invalid_before_nsec, ctime_boundary_wrap_after)
                .is_confirmed_directory_namespace_drift()
        );

        let invalid_after_nsec: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 3, 11, 21, -1);
        assert!(
            !IdentityChangeFacts::new(before, invalid_after_nsec)
                .is_confirmed_directory_namespace_drift()
        );

        let backward_seconds: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 4, 12, 20, 999_999_999);
        assert!(
            !IdentityChangeFacts::new(ctime_boundary_wrap_after, backward_seconds)
                .is_confirmed_directory_namespace_drift()
        );

        let backwards_ctime: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 29);
        assert!(
            !IdentityChangeFacts::new(before, backwards_ctime)
                .is_confirmed_directory_namespace_drift()
        );

        let invalid_ctime_nsec: MetadataIdentity =
            (1, 2, 1000, 1000, 0o040700, 3, 11, 21, 1_000_000_000);
        assert!(
            !IdentityChangeFacts::new(before, invalid_ctime_nsec)
                .is_confirmed_directory_namespace_drift()
        );

        for changed in [
            (0, "device"),
            (1, "inode"),
            (2, "owner"),
            (3, "group"),
            (4, "mode"),
        ] {
            let mut hostile = after;
            match changed.0 {
                0 => hostile.0 += 1,
                1 => hostile.1 += 1,
                2 => hostile.2 += 1,
                3 => hostile.3 += 1,
                4 => hostile.4 = 0o100600,
                _ => unreachable!(),
            }
            assert!(
                !IdentityChangeFacts::new(before, hostile).is_confirmed_directory_namespace_drift(),
                "hostile {0} drift must not be retryable",
                changed.1
            );
        }

        let regular_before: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 1, 10, 20, 30);
        let regular_after: MetadataIdentity = (1, 2, 1000, 1000, 0o100600, 2, 11, 20, 31);
        assert!(
            !IdentityChangeFacts::new(regular_before, regular_after)
                .is_confirmed_directory_namespace_drift()
        );

        let missing_one_field: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 30);
        assert!(
            !IdentityChangeFacts::new(before, missing_one_field)
                .is_confirmed_directory_namespace_drift()
        );
    }

    #[cfg(unix)]
    #[test]
    fn observed_query_exposes_typed_drift_without_error_string_parsing() {
        let mut query = acquisition::FakeQuery::new();
        let mut count = 0;
        let observed = query_acquired_observed(&mut query, || {
            count += 1;
            Ok(if count == 1 {
                (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30)
            } else {
                (1, 2, 1000, 1000, 0o040700, 3, 11, 20, 31)
            })
        })
        .unwrap();
        match observed {
            AclQueryObservation::MetadataChanged {
                facts, snapshot, ..
            } => {
                assert!(facts.is_confirmed_directory_namespace_drift());
                assert!(snapshot.is_present());
                assert_eq!(snapshot.security_bytes(), export(0, &[]));
            }
            AclQueryObservation::Stable { .. } => panic!("expected typed metadata drift"),
        }
    }

    #[cfg(unix)]
    #[test]
    fn observed_query_keeps_typed_metadata_on_stable_branch() {
        let mut query = acquisition::FakeQuery::new();
        let identity: MetadataIdentity = (1, 2, 1000, 1000, 0o040700, 2, 10, 20, 30);
        let observed = query_acquired_observed(&mut query, || Ok(identity)).unwrap();
        match observed {
            AclQueryObservation::Stable {
                before,
                after,
                acl_present,
                ..
            } => {
                assert_eq!(before, identity);
                assert_eq!(after, identity);
                assert!(acl_present);
            }
            AclQueryObservation::MetadataChanged { .. } => {
                panic!("equal metadata must produce a stable typed observation")
            }
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn native_query_on_a_non_darwin_host_is_never_empty_success() {
        let file = File::open(std::env::current_exe().unwrap()).unwrap();
        assert_eq!(
            MacosAclSnapshot::query_fd(&file).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn r43_a3_xnu_kauth_mutation_and_non_mutation_rights_match_table() {
        assert_eq!(KNOWN_RIGHTS, 0x3ffe | (1 << 20));
        for right in [
            KAUTH_VNODE_WRITE_DATA,
            KAUTH_VNODE_DELETE,
            KAUTH_VNODE_APPEND_DATA,
            KAUTH_VNODE_DELETE_CHILD,
            KAUTH_VNODE_WRITE_ATTRIBUTES,
            KAUTH_VNODE_WRITE_EXTATTRIBUTES,
            KAUTH_VNODE_WRITE_SECURITY,
            KAUTH_VNODE_TAKE_OWNERSHIP,
        ] {
            assert_eq!(
                policy(&export(0, &[([3; 16], 1, right)]), true)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied,
                "XNU mutation right 0x{right:x} must be rejected for foreign principal"
            );
        }
        for right in [
            KAUTH_VNODE_READ_DATA,
            KAUTH_VNODE_EXECUTE,
            KAUTH_VNODE_READ_ATTRIBUTES,
            KAUTH_VNODE_READ_EXTATTRIBUTES,
            KAUTH_VNODE_READ_SECURITY,
            KAUTH_VNODE_SYNCHRONIZE,
        ] {
            assert!(
                policy(&export(0, &[([3; 16], 1, right)]), true).is_ok(),
                "XNU non-mutation right 0x{right:x} must remain allowed"
            );
        }
    }
}
