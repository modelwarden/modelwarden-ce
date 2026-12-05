//! Retained nofollow filesystem authority for a single LaunchAgent operation.
//! No ACL/permission repair is performed. Root and the current account are
//! trusted OS actors; checked FDs do not make their later changes impossible.

#[cfg(target_os = "macos")]
use crate::package_paths::PackagePathPhase;
use crate::package_paths::{EntryKind, PUBLIC_LINK_TARGET, Presence};
use mw_core::sensitive_file::macos_acl::{MacosAclRole, MacosAclSnapshot};
use std::{
    ffi::{CString, OsStr},
    fs::File,
    io,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path, PathBuf},
};

const USER_DIRECTORIES: [&str; 4] = [
    "Library",
    "Library/LaunchAgents",
    "Library/Logs",
    "Library/Logs/ModelWarden",
];
const MAX_COMPONENTS: usize = 128;

#[derive(Clone, Copy, Debug)]
enum Role {
    SharedDirectory,
    SharedExecutable,
    PackageDirectory,
    PackageRegular,
    PackageLink,
    PrivateAuthorization,
    UserAncestor(u32),
    UserDirectory(u32),
    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "constructed only by fixture_with_package_entries for tests/macos_package_paths_test.rs"
    )]
    FixtureRegular(u32),
    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "constructed only by fixture_with_package_entries for tests/macos_package_paths_test.rs"
    )]
    FixtureLink(u32),
    #[cfg(test)]
    #[allow(
        dead_code,
        reason = "constructed only by fixture_with_package_entries for tests/macos_package_paths_test.rs"
    )]
    FixtureAuthorization(u32),
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Snapshot {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    executable_metadata: Option<(u64, u64, i64, i64, i64, i64)>,
    acl: MacosAclSnapshot,
}

#[derive(Debug)]
struct Node {
    file: File,
    name: Option<CString>,
    role: Role,
    snapshot: Snapshot,
}

#[derive(Debug)]
struct RetainedPath {
    path: PathBuf,
    nodes: Vec<Node>,
}

/// Stored in NormalizedSpec; every live operation holds the complete existing
/// chains, and installation appends newly created fixed directories here.
#[derive(Debug)]
pub(super) struct RegistrationSecurity {
    shared: RetainedPath,
    home: RetainedPath,
    directories: Vec<RetainedPath>,
    uid: u32,
}

impl RegistrationSecurity {
    pub(super) fn open(executable: &Path, home: &Path, uid: u32) -> io::Result<Self> {
        let query = MacosAclSnapshot::query_fd;
        let shared = RetainedPath::open_absolute(executable, true, uid, &query)?;
        let home = RetainedPath::open_absolute(home, false, uid, &query)?;
        let mut security = Self {
            shared,
            home,
            directories: Vec::new(),
            uid,
        };
        for relative in USER_DIRECTORIES {
            if let Some(directory) =
                security
                    .home
                    .extend_directory(Path::new(relative), uid, false, &query)?
            {
                security.directories.push(directory);
            }
        }
        security.verify()?;
        Ok(security)
    }

    pub(super) fn verify(&self) -> io::Result<()> {
        let query = MacosAclSnapshot::query_fd;
        self.shared.verify(&query)?;
        self.home.verify(&query)?;
        for directory in &self.directories {
            directory.verify(&query)?;
        }
        Ok(())
    }

    pub(super) fn with_checked_paths<T>(
        &self,
        action: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        checked_operation(|| self.verify(), action)
    }

    pub(super) fn ensure_directories(&mut self) -> io::Result<()> {
        self.verify()?;
        let query = MacosAclSnapshot::query_fd;
        for relative in ["Library/LaunchAgents", "Library/Logs/ModelWarden"] {
            let directory = self
                .home
                .extend_directory(Path::new(relative), self.uid, true, &query)?
                .ok_or_else(|| denied("created LaunchAgent directory was not retained"))?;
            // Keep old guards too: replacement of an initially observed prefix
            // remains a failure, rather than silently adopting its new object.
            self.directories.push(directory);
        }
        self.verify()
    }
}

impl RetainedPath {
    #[cfg(target_os = "macos")]
    fn close_checked(self) -> io::Result<()> {
        use std::os::fd::IntoRawFd;
        let mut failures = Vec::new();
        for node in self.nodes.into_iter().rev() {
            let fd = node.file.into_raw_fd();
            // SAFETY: consume each owned FD exactly once. Never retry an
            // ambiguous close, which could target a subsequently recycled FD.
            if unsafe { libc::close(fd) } == -1 {
                failures.push(io::Error::last_os_error().to_string());
            }
        }
        if failures.is_empty() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "retained package FD close failed: {}",
                failures.join("; ")
            )))
        }
    }
    fn open_absolute(
        path: &Path,
        shared: bool,
        uid: u32,
        query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    ) -> io::Result<Self> {
        let names = components(path, true)?;
        let root_role = if shared {
            Role::SharedDirectory
        } else {
            Role::UserAncestor(uid)
        };
        let mut retained = Self::open_root(root_role, query)?;
        for (index, name) in names.iter().enumerate() {
            let last = index + 1 == names.len();
            let role = if shared && last {
                Role::SharedExecutable
            } else if shared {
                Role::SharedDirectory
            } else if last {
                Role::UserDirectory(uid)
            } else {
                Role::UserAncestor(uid)
            };
            retained.open_child(name, role, query)?;
        }
        if retained.path != path {
            return Err(denied(
                "retained path differs from the requested absolute path",
            ));
        }
        retained.verify(query)?;
        Ok(retained)
    }

    fn open_root(
        root_role: Role,
        query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    ) -> io::Result<Self> {
        let root = CString::new("/").expect("fixed root");
        // SAFETY: fixed root and non-following directory flags return one FD.
        let fd = unsafe { libc::open(root.as_ptr(), directory_flags()) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: fd is newly owned.
        let file = unsafe { File::from_raw_fd(fd) };
        let snapshot = observe(&file, root_role, query)?;
        let retained = Self {
            path: PathBuf::from("/"),
            nodes: vec![Node {
                file,
                name: None,
                role: root_role,
                snapshot,
            }],
        };
        retained.verify(query)?;
        Ok(retained)
    }

    fn duplicate(&self) -> io::Result<Self> {
        let mut nodes = Vec::with_capacity(self.nodes.len());
        for node in &self.nodes {
            nodes.push(Node {
                file: node.file.try_clone()?,
                name: node.name.clone(),
                role: node.role,
                snapshot: node.snapshot.clone(),
            });
        }
        Ok(Self {
            path: self.path.clone(),
            nodes,
        })
    }

    fn extend_directory(
        &self,
        relative: &Path,
        uid: u32,
        create: bool,
        query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    ) -> io::Result<Option<Self>> {
        let names = components(relative, false)?;
        self.verify(query)?;
        let mut retained = self.duplicate()?;
        for name in names {
            match retained.open_child(name, Role::UserDirectory(uid), query) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound && !create => {
                    return Ok(None);
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    retained.verify(query)?;
                    let name_c = c_name(name)?;
                    let parent = retained.nodes.last().expect("retained root");
                    // SAFETY: create only this fixed direct child under the
                    // checked live parent. Existing entries are never chmodded.
                    let result =
                        unsafe { libc::mkdirat(parent.file.as_raw_fd(), name_c.as_ptr(), 0o700) };
                    if result == -1 {
                        let create_error = io::Error::last_os_error();
                        if create_error.kind() != io::ErrorKind::AlreadyExists {
                            return Err(create_error);
                        }
                    }
                    // An existing/raced entry must meet all checks; no adoption
                    // of unsafe inherited grants, owner, mode, link, or type.
                    retained.open_child(name, Role::UserDirectory(uid), query)?;
                }
                Err(error) => return Err(error),
            }
        }
        retained.verify(query)?;
        Ok(Some(retained))
    }

    fn open_child(
        &mut self,
        name: &OsStr,
        role: Role,
        query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    ) -> io::Result<()> {
        self.verify(query)?;
        let parent = self.nodes.last().expect("retained root");
        let name_c = c_name(name)?;
        let before = placement(&parent.file, &name_c)?;
        let expected_type = if role.is_link() {
            libc::S_IFLNK
        } else if role.is_regular() {
            libc::S_IFREG
        } else {
            libc::S_IFDIR
        };
        if before.st_mode & libc::S_IFMT != expected_type {
            return Err(denied(
                "LaunchAgent path contains a symlink or an unexpected object type",
            ));
        }
        let flags = if role.is_link() {
            link_flags()?
        } else if role.is_regular() {
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
        } else {
            directory_flags()
        };
        // SAFETY: one validated NUL-free direct name under a retained parent.
        let fd = unsafe { libc::openat(parent.file.as_raw_fd(), name_c.as_ptr(), flags) };
        if fd == -1 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful openat returned this owned FD.
        let file = unsafe { File::from_raw_fd(fd) };
        let snapshot = observe(&file, role, query)?;
        if !same_object(&before, &snapshot)
            || !same_object(&placement(&parent.file, &name_c)?, &snapshot)
        {
            return Err(denied(
                "LaunchAgent child identity changed during retained open",
            ));
        }
        self.path.push(name);
        self.nodes.push(Node {
            file,
            name: Some(name_c),
            role,
            snapshot,
        });
        self.verify(query)
    }

    fn verify(&self, query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>) -> io::Result<()> {
        for (index, node) in self.nodes.iter().enumerate() {
            if observe(&node.file, node.role, query)? != node.snapshot {
                return Err(denied(
                    "retained LaunchAgent object identity or security policy changed",
                ));
            }
            if let Some(name) = &node.name {
                let parent = &self.nodes[index - 1].file;
                if !same_object(&placement(parent, name)?, &node.snapshot) {
                    return Err(denied(
                        "retained LaunchAgent child no longer has its original parent placement",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Role {
    fn is_regular(self) -> bool {
        match self {
            Self::SharedExecutable | Self::PackageRegular | Self::PrivateAuthorization => true,
            #[cfg(test)]
            Self::FixtureRegular(_) | Self::FixtureAuthorization(_) => true,
            _ => false,
        }
    }

    fn is_link(self) -> bool {
        match self {
            Self::PackageLink => true,
            #[cfg(test)]
            Self::FixtureLink(_) => true,
            _ => false,
        }
    }

    fn is_private_authorization(self) -> bool {
        match self {
            Self::PrivateAuthorization => true,
            #[cfg(test)]
            Self::FixtureAuthorization(_) => true,
            _ => false,
        }
    }
}

/// An absent target retains its nearest existing directory and the *first*
/// missing direct name. It never reports an ACL/query/open failure as absence.
struct PackageEntryGuard {
    retained: RetainedPath,
    missing: Option<CString>,
    public_link: bool,
}

impl PackageEntryGuard {
    fn open(
        base: &RetainedPath,
        names: &[&OsStr],
        directory_role: Role,
        leaf_role: Role,
        presence: Presence,
        query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    ) -> io::Result<Self> {
        base.verify(query)?;
        let mut retained = base.duplicate()?;
        for (index, name) in names.iter().enumerate() {
            retained.verify(query)?;
            let last = index + 1 == names.len();
            let name_c = c_name(name)?;
            let parent = &retained.nodes.last().expect("retained root").file;
            match placement(parent, &name_c) {
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                    if presence == Presence::Required {
                        return Err(denied("required package payload is absent"));
                    }
                    let guard = Self {
                        retained,
                        missing: Some(name_c),
                        public_link: false,
                    };
                    guard.verify(query)?;
                    return Ok(guard);
                }
                Err(error) => return Err(error),
                Ok(_) if last && presence == Presence::Absent => {
                    return Err(denied(
                        "package phase requires this payload or rollback authorization to be absent",
                    ));
                }
                Ok(_) => {}
            }
            // A disappearance/error here is a race or failed native check,
            // never a reason to adopt a new optional-absence observation.
            retained.open_child(name, if last { leaf_role } else { directory_role }, query)?;
        }
        let guard = Self {
            retained,
            missing: None,
            public_link: leaf_role.is_link(),
        };
        guard.verify(query)?;
        Ok(guard)
    }

    fn verify(&self, query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>) -> io::Result<()> {
        self.retained.verify(query)?;
        if let Some(name) = &self.missing {
            let parent = &self.retained.nodes.last().expect("retained prefix").file;
            match placement(parent, name) {
                Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {}
                Err(error) => return Err(error),
                Ok(_) => {
                    return Err(denied(
                        "previously absent package prefix or leaf appeared during validation",
                    ));
                }
            }
        } else if self.public_link {
            let nodes = &self.retained.nodes;
            let leaf = nodes.last().expect("retained public link");
            let parent = &nodes[nodes.len() - 2].file;
            let name = leaf.name.as_ref().expect("direct public link name");
            let mut bytes = [0_u8; 1025];
            // SAFETY: bounded output and one direct name beneath a held parent;
            // the link itself is retained and placement checked on both sides.
            let count = unsafe {
                libc::readlinkat(
                    parent.as_raw_fd(),
                    name.as_ptr(),
                    bytes.as_mut_ptr().cast(),
                    bytes.len(),
                )
            };
            if count == -1 {
                return Err(io::Error::last_os_error());
            }
            let count = usize::try_from(count).map_err(|_| denied("invalid public link length"))?;
            if count >= bytes.len() || &bytes[..count] != PUBLIC_LINK_TARGET.as_bytes() {
                return Err(denied(
                    "public package link does not have its exact fixed absolute target",
                ));
            }
        }
        self.retained.verify(query)
    }
}

/// The only production package traversal entrypoint. All paths, roles and
/// phase obligations originate from the closed table, and every chain stays
/// retained until all six observations receive a final readback.
#[cfg(target_os = "macos")]
pub(super) fn check_package_paths(phase: PackagePathPhase) -> io::Result<()> {
    let query = MacosAclSnapshot::query_fd;
    let root = RetainedPath::open_root(Role::PackageDirectory, &query)?;
    let mut guards = Vec::with_capacity(6);
    let result = (|| {
        for entry in crate::package_paths::entries(phase) {
            let names = components(Path::new(entry.path), true)?;
            let leaf_role = match entry.kind {
                EntryKind::SharedRegular => Role::PackageRegular,
                EntryKind::PublicLink => Role::PackageLink,
                EntryKind::PrivateAuthorization => Role::PrivateAuthorization,
            };
            guards.push(PackageEntryGuard::open(
                &root,
                &names,
                Role::PackageDirectory,
                leaf_role,
                entry.presence,
                &query,
            )?);
        }
        for guard in &guards {
            guard.verify(&query)?;
        }
        root.verify(&query)
    })();
    let mut failures = Vec::new();
    for guard in guards.into_iter().rev() {
        if let Err(error) = guard.retained.close_checked() {
            failures.push(error.to_string());
        }
    }
    if let Err(error) = root.close_checked() {
        failures.push(error.to_string());
    }
    match (result, failures.is_empty()) {
        (result, true) => result,
        (Err(primary), false) => Err(io::Error::new(
            primary.kind(),
            format!(
                "{primary}; package cleanup also failed: {}",
                failures.join("; ")
            ),
        )),
        (Ok(()), false) => Err(io::Error::other(format!(
            "package cleanup failed: {}",
            failures.join("; ")
        ))),
    }
}

fn link_flags() -> io::Result<i32> {
    #[cfg(target_os = "macos")]
    {
        // O_SYMLINK opens the link object, not its target. Its exact type,
        // native FD ACL, and parent-relative placement must still validate.
        Ok(libc::O_RDONLY | libc::O_SYMLINK | libc::O_CLOEXEC | libc::O_NONBLOCK)
    }
    #[cfg(all(test, target_os = "linux"))]
    {
        // Portable ordering/placement fixtures only; not a Darwin API proof.
        Ok(libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)
    }
    #[cfg(not(any(target_os = "macos", all(test, target_os = "linux"))))]
    {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "native link-object opening is not supported on this test host",
        ))
    }
}

fn observe(
    file: &File,
    role: Role,
    query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
) -> io::Result<Snapshot> {
    let before = file.metadata()?;
    validate_metadata(&before, role)?;
    let acl = query(file)?;
    if role.is_private_authorization() && acl.is_present() {
        return Err(denied(
            "rollback authorization must have no extended ACL, including an explicit empty ACL",
        ));
    }
    let acl_role =
        if matches!(role, Role::SharedDirectory | Role::SharedExecutable) || before.uid() == 0 {
            MacosAclRole::RootShared
        } else {
            MacosAclRole::CurrentUser
        };
    acl.validate_role(acl_role)?;
    let after = file.metadata()?;
    validate_metadata(&after, role)?;
    let snapshot = |metadata: &std::fs::Metadata, acl: MacosAclSnapshot| Snapshot {
        dev: metadata.dev(),
        ino: metadata.ino(),
        uid: metadata.uid(),
        gid: metadata.gid(),
        mode: metadata.mode(),
        executable_metadata: (role.is_regular() || role.is_link()).then_some((
            metadata.nlink(),
            metadata.size(),
            metadata.mtime(),
            metadata.mtime_nsec(),
            metadata.ctime(),
            metadata.ctime_nsec(),
        )),
        acl,
    };
    let before = snapshot(&before, acl.clone());
    let after = snapshot(&after, acl);
    if before != after {
        return Err(denied(
            "LaunchAgent object changed while its ACL was queried",
        ));
    }
    Ok(after)
}

fn validate_metadata(metadata: &std::fs::Metadata, role: Role) -> io::Result<()> {
    if metadata.nlink() == 0 {
        return Err(denied("LaunchAgent path object was unlinked"));
    }
    let safe = match role {
        Role::SharedDirectory => {
            metadata.is_dir()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.mode() & 0o022 == 0
        }
        Role::SharedExecutable => {
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.mode() & 0o022 == 0
        }
        // A non-writable group ID is not an ACL authority. In particular the
        // fixed /private/var/run ancestry need not be root:wheel. Existing
        // LaunchAgent SharedDirectory policy above remains unchanged.
        Role::PackageDirectory => {
            metadata.is_dir() && metadata.uid() == 0 && metadata.mode() & 0o022 == 0
        }
        Role::PackageRegular => {
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.mode() & 0o022 == 0
        }
        Role::PackageLink => {
            metadata.file_type().is_symlink()
                && metadata.uid() == 0
                && metadata.gid() == 0
                && metadata.nlink() == 1
        }
        Role::PrivateAuthorization => {
            metadata.is_file()
                && metadata.uid() == 0
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1
        }
        Role::UserDirectory(uid) => {
            metadata.is_dir() && metadata.uid() == uid && metadata.mode() & 0o022 == 0
        }
        Role::UserAncestor(uid) => {
            metadata.is_dir()
                && (metadata.uid() == 0 || metadata.uid() == uid)
                && (metadata.mode() & 0o022 == 0
                    || metadata.uid() == 0 && metadata.mode() & 0o1000 != 0)
        }
        #[cfg(test)]
        Role::FixtureRegular(uid) => {
            metadata.is_file() && metadata.uid() == uid && metadata.mode() & 0o022 == 0
        }
        #[cfg(test)]
        Role::FixtureLink(uid) => {
            metadata.file_type().is_symlink() && metadata.uid() == uid && metadata.nlink() == 1
        }
        #[cfg(test)]
        Role::FixtureAuthorization(uid) => {
            metadata.is_file()
                && metadata.uid() == uid
                && metadata.mode() & 0o077 == 0
                && metadata.nlink() == 1
        }
    };
    if !safe {
        return Err(denied(
            "LaunchAgent path owner, group, type, or mode is unsafe for its role",
        ));
    }
    Ok(())
}

fn placement(parent: &File, name: &CString) -> io::Result<libc::stat> {
    let mut output = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: parent is retained and output is writable; never follow a link.
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            output.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == -1 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful fstatat initialized the stat record.
    Ok(unsafe { output.assume_init() })
}

// Darwin uses narrower dev/mode fields than Linux. Keep the normalization
// explicit while the portable tests compile this same implementation on Linux.
#[allow(clippy::unnecessary_cast)]
fn same_object(metadata: &libc::stat, snapshot: &Snapshot) -> bool {
    metadata.st_dev as u64 == snapshot.dev
        && metadata.st_ino as u64 == snapshot.ino
        && metadata.st_mode as u32 == snapshot.mode
        && metadata.st_uid == snapshot.uid
        && metadata.st_gid == snapshot.gid
}

fn components(path: &Path, absolute: bool) -> io::Result<Vec<&OsStr>> {
    if path.is_absolute() != absolute || path.as_os_str().as_bytes().len() > 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LaunchAgent retained path has an invalid root or length",
        ));
    }
    let mut names = Vec::new();
    for component in path.components() {
        match component {
            Component::RootDir if absolute => {}
            Component::Normal(name) => names.push(name),
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "LaunchAgent retained path contains traversal",
                ));
            }
        }
    }
    if names.is_empty() || names.len() > MAX_COMPONENTS {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "LaunchAgent retained path has an invalid component count",
        ));
    }
    Ok(names)
}

fn c_name(name: &OsStr) -> io::Result<CString> {
    CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "LaunchAgent path contains NUL"))
}
fn directory_flags() -> i32 {
    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
}
fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

fn checked_operation<T>(
    verify: impl Fn() -> io::Result<()>,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    verify()?;
    let result = action();
    let post = verify();
    match (result, post) {
        (Err(primary), Err(secondary)) => Err(io::Error::new(
            primary.kind(),
            format!("{primary}; retained path revalidation also failed: {secondary}"),
        )),
        (Err(primary), _) => Err(primary),
        (Ok(_), Err(error)) => Err(error),
        (Ok(value), Ok(())) => Ok(value),
    }
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "used by tests/macos_path_security_test.rs, which includes this file via #[path]; the lib's own macOS test build does not call it"
)]
pub(super) fn fixture_with_directory<T>(
    path: &Path,
    query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    // Production has no injected query: RegistrationSecurity always calls the
    // actual native FD query. Portable tests exercise this same held traversal.
    let guard = RetainedPath::open_absolute(path, false, unsafe { libc::geteuid() }, query)?;
    checked_operation(|| guard.verify(query), action)
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "used by tests/macos_path_security_test.rs, which includes this file via #[path]; the lib's own macOS test build does not call it"
)]
pub(super) fn fixture_create_directories(
    path: &Path,
    relative: &Path,
    query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
) -> io::Result<()> {
    let uid = unsafe { libc::geteuid() };
    let guard = RetainedPath::open_absolute(path, false, uid, query)?;
    let directory = guard
        .extend_directory(relative, uid, true, query)?
        .ok_or_else(|| denied("fixture directory missing"))?;
    directory.verify(query)?;
    guard.verify(query)
}

#[cfg(test)]
#[allow(
    dead_code,
    reason = "used by tests/macos_package_paths_test.rs, which includes this file via #[path]; the lib's own macOS test build does not call it"
)]
pub(super) fn fixture_with_package_entries<T>(
    root: &Path,
    entries: &[(&Path, EntryKind, Presence)],
    query: &impl Fn(&File) -> io::Result<MacosAclSnapshot>,
    action: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    // Only disposable test paths/owners and injected ACL facts vary. The
    // production direct-child algorithm, presence readback, and link text
    // comparison remain identical. This cannot qualify Darwin O_SYMLINK ACLs.
    let uid = unsafe { libc::geteuid() };
    let base = RetainedPath::open_absolute(root, false, uid, query)?;
    let mut guards = Vec::with_capacity(entries.len());
    for (path, kind, presence) in entries {
        let names = components(path, false)?;
        let leaf_role = match kind {
            EntryKind::SharedRegular => Role::FixtureRegular(uid),
            EntryKind::PublicLink => Role::FixtureLink(uid),
            EntryKind::PrivateAuthorization => Role::FixtureAuthorization(uid),
        };
        guards.push(PackageEntryGuard::open(
            &base,
            &names,
            Role::UserDirectory(uid),
            leaf_role,
            *presence,
            query,
        )?);
    }
    checked_operation(
        || {
            base.verify(query)?;
            for guard in &guards {
                guard.verify(query)?;
            }
            Ok(())
        },
        action,
    )
}
