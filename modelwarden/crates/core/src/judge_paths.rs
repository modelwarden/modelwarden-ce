//! The judge's path lists (review #16315, #16317; review #16323; Reviewer
//! #16319). The user's `judge.blocked_prefixes` and `judge.allowed_prefixes`
//! sit beside an administrator's `judge-paths.json`, which users can't
//! loosen. This module finds, trusts, validates and caches the admin layer and
//! matches entries; the judge file guard applies the order of checks:
//!
//! 1. ModelWarden's own files: always refused.
//! 2. An admin block: refused unless an admin allow covers the file.
//! 3. A user block: refused unless a user allow the admin permits covers it.
//!    An admin allow never lifts a user block: the user can always add blocks.
//! 4. The built-in protections: refused unless an effective allow names the
//!    protected path itself or something inside it.
//! 5. The normal read rules.
//!
//! A block matches any form of the path (as spelled, its lexical form, the
//! real file); an allow matches only the real file (its lexical form when it
//! is missing), so a link or a climb out of an allowed folder is not allowed.

use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;

use serde::Deserialize;

/// The admin layer's file name, in the platform's system folder.
pub const ADMIN_FILE_NAME: &str = "judge-paths.json";

/// Largest admin file read; a larger one is untrusted.
const ADMIN_FILE_MAX_BYTES: u64 = 64 * 1024;

/// Where an administrator puts the managed layer: `/etc/modelwarden/` on
/// Linux and other Unix systems, `/Library/Application Support/ModelWarden/`
/// on macOS, `%ProgramData%\ModelWarden\` on Windows.
pub fn admin_file_path() -> Option<PathBuf> {
    if cfg!(windows) {
        std::env::var_os("ProgramData").map(|data| {
            PathBuf::from(data)
                .join("ModelWarden")
                .join(ADMIN_FILE_NAME)
        })
    } else if cfg!(target_os = "macos") {
        Some(PathBuf::from("/Library/Application Support/ModelWarden").join(ADMIN_FILE_NAME))
    } else {
        Some(PathBuf::from("/etc/modelwarden").join(ADMIN_FILE_NAME))
    }
}

/// The admin file's contents. Every entry is absolute: an admin layer has no
/// one user, so `~` is refused there.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdminPathPolicy {
    #[serde(default)]
    pub blocked_prefixes: Vec<String>,
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
    /// Whether the user's `judge.allowed_prefixes` apply at all.
    #[serde(default)]
    pub allow_user_allowlist: bool,
    /// Where a user allow applies, when the switch is on; empty is anywhere.
    #[serde(default)]
    pub user_allow_within: Vec<String>,
}

/// The admin layer as loaded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminLayer {
    /// No file: the user's lists act alone.
    Absent,
    /// A file owned by the system, with no folder above it a user may write,
    /// and every entry valid.
    Trusted(AdminPathPolicy),
    /// A file that is there but can't be trusted or read whole. Its blocks
    /// that parse still refuse; nothing it allows applies, and user allows
    /// are off. Never treated as no admin layer. When the file can't be read
    /// or parsed at all (`blocks_known` false), its blocks are unknown, so
    /// the guard shares no file outside the agent's working directory.
    Untrusted {
        blocked_prefixes: Vec<String>,
        blocks_known: bool,
        reason: String,
    },
}

/// Where the user's allow entries apply.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserAllows<'a> {
    Anywhere,
    Within(&'a [String]),
    Never,
}

impl AdminLayer {
    pub fn blocked(&self) -> &[String] {
        match self {
            Self::Absent => &[],
            Self::Trusted(policy) => &policy.blocked_prefixes,
            Self::Untrusted {
                blocked_prefixes, ..
            } => blocked_prefixes,
        }
    }

    pub fn allowed(&self) -> &[String] {
        match self {
            Self::Trusted(policy) => &policy.allowed_prefixes,
            Self::Absent | Self::Untrusted { .. } => &[],
        }
    }

    pub fn user_allows(&self) -> UserAllows<'_> {
        match self {
            Self::Absent => UserAllows::Anywhere,
            Self::Trusted(policy) if policy.allow_user_allowlist => {
                if policy.user_allow_within.is_empty() {
                    UserAllows::Anywhere
                } else {
                    UserAllows::Within(&policy.user_allow_within)
                }
            }
            Self::Trusted(_) | Self::Untrusted { .. } => UserAllows::Never,
        }
    }

    /// The file is there but couldn't be read or parsed: the administrator's
    /// blocks are unknown, so nothing outside the agent's folder is shared.
    pub fn blocks_unknown(&self) -> bool {
        matches!(
            self,
            Self::Untrusted {
                blocks_known: false,
                ..
            }
        )
    }

    /// Why the file is not trusted, for the dashboard's warning.
    pub fn warning(&self) -> Option<&str> {
        match self {
            Self::Untrusted { reason, .. } => Some(reason),
            Self::Absent | Self::Trusted(_) => None,
        }
    }
}

/// Why an entry is not accepted: empty, relative, or (in the admin file) `~`.
pub fn entry_error(entry: &str, admin: bool) -> Option<&'static str> {
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Some("an entry is empty");
    }
    let tilde = trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\");
    if tilde && admin {
        return Some("the admin file has no one user: write the absolute path, not ~");
    }
    if !tilde && !Path::new(trimmed).is_absolute() {
        return Some("an entry must be an absolute path or start with ~");
    }
    None
}

/// Why an allow entry (or the admin's area for user allows) is not
/// accepted: [`entry_error`], or a `..`. `a/link/..` is not `a` once a link
/// is in the way, and an allow is matched on its written form, so it must
/// name the place itself. A block with `..` still matches every form of a
/// path, so blocks keep it (Sonnet review of 8b152218, finding 3). On
/// Windows also [`windows_allow_entry_error`]'s refusals.
pub fn allow_entry_error(entry: &str, admin: bool) -> Option<&'static str> {
    entry_error(entry, admin)
        .or_else(|| {
            Path::new(entry.trim())
                .components()
                .any(|part| matches!(part, Component::ParentDir))
                .then_some("an allowed path must not contain `..`")
        })
        .or_else(|| windows_allow_entry_error(entry).filter(|_| cfg!(windows)))
}

/// [`allow_entry_error`] for a user `judge.read_lists` section of `os`, by
/// that OS's spelling (owner #20126): the proxy host's own section keeps the
/// full checks; another OS's entries are checked as text, so a `C:\` entry
/// never fails a Linux load and a `/home` entry never fails a Windows one.
pub fn allow_entry_error_for(entry: &str, os: crate::config::ClientOs) -> Option<&'static str> {
    use crate::config::ClientOs;
    if os == ClientOs::host() {
        return allow_entry_error(entry, false);
    }
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Some("an entry is empty");
    }
    match os {
        ClientOs::Windows => windows_allow_entry_error(trimmed),
        ClientOs::Linux | ClientOs::Macos => {
            let tilde = trimmed == "~" || trimmed.starts_with("~/");
            if !tilde && !trimmed.starts_with('/') {
                return Some("an entry must be an absolute path or start with ~");
            }
            trimmed
                .split('/')
                .any(|part| part == "..")
                .then_some("an allowed path must not contain `..`")
        }
    }
}

/// [`entry_error`] for a block entry of a user `judge.read_lists` section
/// of `os`, by that OS's spelling (see [`allow_entry_error_for`]).
pub fn block_entry_error_for(entry: &str, os: crate::config::ClientOs) -> Option<&'static str> {
    use crate::config::ClientOs;
    if os == ClientOs::host() {
        return entry_error(entry, false);
    }
    let trimmed = entry.trim();
    if trimmed.is_empty() {
        return Some("an entry is empty");
    }
    let tilde = trimmed == "~" || trimmed.starts_with("~/") || trimmed.starts_with("~\\");
    let absolute = match os {
        ClientOs::Windows => windows_key(&trimmed.replace('/', "\\")).is_ok(),
        ClientOs::Linux | ClientOs::Macos => trimmed.starts_with('/'),
    };
    (!tilde && !absolute).then_some("an entry must be an absolute path or start with ~")
}

/// The home folder of the account this process runs as, for `~`.
pub fn process_home() -> Option<PathBuf> {
    ["HOME", "USERPROFILE"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(PathBuf::from)
        .find(|home| home.is_absolute())
}

/// An allow entry so broad it empties the user's block list: the root, a
/// drive root, the home folder or a folder above it (`/home`, `/Users`).
/// Accepted, with a warning (review #16323 (5)); the built-ins still need an
/// entry that names them.
pub fn broad_allow(entry: &str, home: Option<&Path>) -> bool {
    broad_allow_on(entry, home, cfg!(windows))
}

/// [`broad_allow`] with the platform named. On Windows by [`windows_key`],
/// so `c:/` and `C:\` are the same root (review #16388).
fn broad_allow_on(entry: &str, home: Option<&Path>, windows: bool) -> bool {
    let trimmed = entry.trim();
    if matches!(trimmed, "~" | "~/" | "~\\") {
        return true;
    }
    if windows {
        let Ok(key) = windows_key(trimmed) else {
            return false;
        };
        let home = home
            .and_then(Path::to_str)
            .and_then(|home| windows_key(home).ok());
        return key.parts.is_empty() || home.is_some_and(|home| home.starts_with(&key));
    }
    let path = lexical(Path::new(trimmed));
    let mut parts = path
        .components()
        .filter(|part| !matches!(part, Component::CurDir));
    let first = parts.next();
    let second = parts.next();
    let root_only = matches!(
        (first, second),
        (Some(Component::RootDir), None)
            | (Some(Component::Prefix(_)), None)
            | (Some(Component::Prefix(_)), Some(Component::RootDir))
    ) && parts.next().is_none();
    root_only || home.is_some_and(|home| lexical(home).starts_with(&path))
}

/// An entry as a path: `~` from `home`, then its lexical form. None for an
/// entry [`allow_entry_error`] refuses, or a `~` entry without a home; a
/// block with `..` is then in nothing and overlaps nothing, so the wrapper
/// keeps it.
pub fn entry_path(entry: &str, home: Option<&Path>, admin: bool) -> Option<PathBuf> {
    if allow_entry_error(entry, admin).is_some() {
        return None;
    }
    let trimmed = entry.trim();
    let spelled = match trimmed.strip_prefix('~') {
        Some(rest) => home?.join(rest.trim_start_matches(['/', '\\'])),
        None => PathBuf::from(trimmed),
    };
    Some(lexical(&spelled))
}

/// The entry's forms to compare with: its lexical form and, when it exists
/// and only system links lie on its way, its real one. An allow names a
/// place, not wherever a link the agent can swap points today: with a user's
/// own link on the way (an allowed `data` replaced by a link to `~/.ssh`),
/// only the written form counts, so the entry neither moves nor lifts a
/// built-in it doesn't name (Sonnet review of 78a1ad48, finding 2).
fn entry_forms(entry: &str, home: Option<&Path>, admin: bool) -> Vec<PathBuf> {
    let Some(path) = entry_path(entry, home, admin) else {
        return Vec::new();
    };
    let real = system_resolved(&path).filter(|real| *real != path);
    std::iter::once(path).chain(real).collect()
}

/// `path` resolved when every link met on the way, hop by hop through each
/// link's target too, is owned by root (`/tmp` to `/private/tmp` on macOS);
/// None when any link someone else owns is on it, including one inside a
/// root link's target (a root `/opt/p` to a user folder the user later
/// swaps for a link: Sonnet review of 8b152218, finding 2).
#[cfg(unix)]
fn system_resolved(path: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::MetadataExt;
    resolve_through_links(path, &|_, link| link.uid() == 0)
}

/// Other platforms: the written form only. Windows compares it by
/// [`windows_key`]; a junction on an entry's way counts as written, as a
/// user's link does on Unix (review #16388).
#[cfg(not(unix))]
fn system_resolved(_path: &Path) -> Option<PathBuf> {
    None
}

/// Resolve an absolute `path` one component at a time as the kernel does,
/// following a link only when `system_link` accepts it; None on a refused
/// link, a missing place, or more than 40 links.
#[cfg(unix)]
fn resolve_through_links(
    path: &Path,
    system_link: &dyn Fn(&Path, &std::fs::Metadata) -> bool,
) -> Option<PathBuf> {
    use std::collections::VecDeque;
    use std::ffi::OsString;
    if !path.is_absolute() {
        return None;
    }
    let parts = |path: &Path| -> Vec<OsString> {
        path.components()
            .filter(|part| !matches!(part, Component::RootDir | Component::Prefix(_)))
            .map(|part| part.as_os_str().to_os_string())
            .collect()
    };
    let mut resolved = PathBuf::from("/");
    let mut pending: VecDeque<OsString> = parts(path).into();
    let mut links = 0;
    while let Some(part) = pending.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            resolved.pop();
            continue;
        }
        let next = resolved.join(&part);
        let found = std::fs::symlink_metadata(&next).ok()?;
        if !found.file_type().is_symlink() {
            resolved = next;
            continue;
        }
        links += 1;
        if links > 40 || !system_link(&next, &found) {
            return None;
        }
        let target = std::fs::read_link(&next).ok()?;
        if target.is_absolute() {
            resolved = PathBuf::from("/");
        }
        for part in parts(&target).into_iter().rev() {
            pending.push_front(part);
        }
    }
    Some(resolved)
}

/// An allow entry that goes through a link the user owns: it covers only
/// the path as written, never where the link points, so it may never match
/// (Sonnet review of 8b152218, finding 5). For a warning.
pub fn allow_through_user_link(entry: &str, home: Option<&Path>) -> bool {
    let Some(path) = entry_path(entry, home, false) else {
        return false;
    };
    // Windows' canonical form always differs (`\\?\`): its rows come later.
    cfg!(unix)
        && path.canonicalize().is_ok_and(|real| real != path)
        && system_resolved(&path).is_none()
}

/// The allow entries that cover `real` (the real file, or its lexical form
/// when it is missing), as their matching forms. Whole components, exactly:
/// an allow never folds case (`deny_starts_with` is for blocks only); on
/// Windows by [`windows_key`], which folds ASCII letters only.
pub fn allows_covering(
    real: &Path,
    entries: &[String],
    home: Option<&Path>,
    admin: bool,
) -> Vec<PathBuf> {
    entries
        .iter()
        .flat_map(|entry| entry_forms(entry, home, admin))
        .filter(|form| covers(real, form))
        .collect()
}

/// Whether entry `inner` lies inside entry `outer` (or is it), by whole
/// components after `~` and the lexical form. An entry this module can't
/// read (relative, or an environment template like `%USERPROFILE%`) is in
/// nothing.
pub fn entry_inside(inner: &str, outer: &str, home: Option<&Path>) -> bool {
    match (
        entry_path(inner, home, false),
        entry_path(outer, home, false),
    ) {
        (Some(inner), Some(outer)) => covers(&inner, &outer),
        _ => false,
    }
}

/// Whether an allow form (as [`allows_covering`] gives it) is block entry
/// `block`'s own path or lies inside it, by the block's written form or its
/// real one through system links only (as an allow's): then the allow lifts
/// that block; a broader allow never does (the more specific entry wins:
/// review #16375, review #16381). A block this module can't read (`..`, an
/// environment template) is lifted by nothing.
pub fn allow_inside_block(allow: &Path, block: &str, home: Option<&Path>) -> bool {
    let Some(block) = entry_path(block, home, false) else {
        return false;
    };
    covers(allow, &block) || system_resolved(&block).is_some_and(|real| covers(allow, &real))
}

/// The wrapper's own block list, given the lists' allows (review #16317):
/// each built-in default no allow names something inside, and each listed
/// block no allow overlaps. A block an allow could lift is left to the judge
/// file guard, which decides per file; the guard keeps every built-in itself.
pub fn wrapper_blocked_prefixes(
    defaults: &[String],
    user_blocked: &[String],
    user_allowed: &[String],
    admin: &AdminLayer,
    home: Option<&Path>,
) -> Vec<String> {
    // Only the user allows the admin layer lets act (Sonnet review of
    // 78a1ad48, finding 3): none when off, those inside the area when scoped.
    let user_allows: Vec<&String> = match admin.user_allows() {
        UserAllows::Never => Vec::new(),
        UserAllows::Anywhere => user_allowed.iter().collect(),
        UserAllows::Within(area) => user_allowed
            .iter()
            .filter(|allow| area.iter().any(|place| entry_inside(allow, place, home)))
            .collect(),
    };
    let allows: Vec<&String> = admin.allowed().iter().chain(user_allows.clone()).collect();
    // Only an allow inside a block (or equal to it) lifts that block (the
    // more specific entry wins); a block inside a broader allow keeps
    // refusing, here as in the guard.
    let overlaps = |block: &str, allowed: &[&String]| {
        allowed.iter().any(|allow| entry_inside(allow, block, home))
    };
    let admin_allows: Vec<&String> = admin.allowed().iter().collect();
    defaults
        .iter()
        .filter(|block| !allows.iter().any(|allow| entry_inside(allow, block, home)))
        .chain(
            user_blocked
                .iter()
                .filter(|block| !overlaps(block, &user_allows)),
        )
        .chain(
            admin
                .blocked()
                .iter()
                .filter(|block| !overlaps(block, &admin_allows)),
        )
        .cloned()
        .collect()
}

/// Whether `real` is inside one of `within` (a user allow's admitted area).
pub fn within(real: &Path, within: &[String]) -> bool {
    within
        .iter()
        .flat_map(|entry| entry_forms(entry, None, true))
        .any(|form| covers(real, &form))
}

/// `.` and `..` resolved by text, as the kernel would with no link in the way.
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !out.has_root() {
                    out.push(part);
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Whether allow form `form` covers `real`: `real` is `form` or lies inside
/// it, by whole components. On Windows by [`windows_key`] (review #16323 (4)):
/// a path either side has no key for (relative, a device path, a stream
/// name, not Unicode) covers nothing, so an allow fails safe. Elsewhere
/// exactly: an allow never folds case on Unix.
fn covers(real: &Path, form: &Path) -> bool {
    covers_on(real, form, cfg!(windows))
}

/// [`covers`] with the platform named, so Linux pins the Windows rows.
fn covers_on(real: &Path, form: &Path, windows: bool) -> bool {
    if !windows {
        return real.starts_with(form);
    }
    match (
        real.to_str().map(windows_key),
        form.to_str().map(windows_key),
    ) {
        (Some(Ok(real)), Some(Ok(form))) => real.starts_with(&form),
        _ => false,
    }
}

/// A Windows path as the judge's allows compare it (review #16323 (4)): the
/// `\\?\` prefix gone (`\\?\UNC\srv\share` read as `\\srv\share`), `/` read
/// as `\`, `.` and `..` resolved by text, and ASCII letters folded. Other
/// letters compare exactly: NTFS folds case by its own `$UpCase` table, and
/// a wider fold on the allow side would lift a file NTFS keeps apart, so a
/// non-ASCII name in another case simply doesn't match (it fails safe; Reviewer
/// #16397, review #16403). Blocks keep the deny-side fold of `mw_wrapper`.
///
/// It has no `cfg`, so Linux pins every row; only Windows compares allows
/// with it. Stated limits (review #16388):
/// - a folder made case-sensitive (`fsutil file setCaseSensitiveInfo`, as WSL
///   uses) still folds ASCII, so one more spelling can match there; that
///   folder's owner made both names;
/// - so does a share whose server compares names exactly (`\\wsl$\…`,
///   `\\wsl.localhost\…`, a Samba share set case-sensitive): an allow of
///   `…\Proj` also covers a `…\proj` beside it, which another user of that
///   share may have made (Sonnet review of fc9e83a4);
/// - a mapped drive: `canonicalize` gives `\\?\UNC\…`, so an entry `Z:\x`
///   never matches it (fails safe);
/// - a junction or link in an entry's path: the entry counts as written, as
///   on Unix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsKey {
    /// `c:` for a drive, `\\server\share` for a share, ASCII letters folded.
    root: String,
    /// The components, ASCII letters folded.
    parts: Vec<String>,
}

/// Why a path has no [`WindowsKey`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsKeyError {
    /// Drive-relative (`C:foo`), rooted with no drive (`\foo`), or relative.
    NotAbsolute,
    /// `\\.\…`, `\??\…`, `\\?\GLOBALROOT\…`, `\\?\Volume{…}\…`, a share on
    /// server `.` or `?` (`\\?\UNC\?\…`), or a DOS device name as a
    /// component (`NUL`, `con.txt`, `COM1`, `CONIN$`): Win32 opens the
    /// device, not a file in the folder (review #16712 F2).
    DevicePath,
    /// A `:` after the drive's: an NTFS stream (`a.txt:secret`, `::$DATA`).
    StreamName,
    /// A component other than `.` and `..` that ends in a dot or a space
    /// (`x.`, `x `, `...`, `.. .`): Win32 strips those, and whether before or
    /// after it reads `..` must not decide an allow (review #16712 F1).
    Rewritten,
}

impl WindowsKey {
    /// Whether `self` is `prefix` or lies inside it, by whole components.
    pub fn starts_with(&self, prefix: &WindowsKey) -> bool {
        self.root == prefix.root
            && self.parts.len() >= prefix.parts.len()
            && self.parts.iter().zip(&prefix.parts).all(|(a, b)| a == b)
    }
}

/// `path`'s [`WindowsKey`], or why it has none.
pub fn windows_key(path: &str) -> Result<WindowsKey, WindowsKeyError> {
    let text = path.replace('/', "\\");
    let (root, rest) = if let Some(after) = strip_prefix_ascii(&text, "\\\\?\\UNC\\") {
        share_root(after)?
    } else if let Some(after) = text.strip_prefix("\\\\?\\") {
        drive_root(after).ok_or(WindowsKeyError::DevicePath)?
    } else if text.starts_with("\\\\.\\") || text.starts_with("\\??\\") {
        return Err(WindowsKeyError::DevicePath);
    } else if let Some(after) = text.strip_prefix("\\\\") {
        share_root(after)?
    } else {
        drive_root(&text).ok_or(WindowsKeyError::NotAbsolute)?
    };
    let mut parts: Vec<String> = Vec::new();
    for part in rest.split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            name if name.contains(':') => return Err(WindowsKeyError::StreamName),
            name if name.ends_with(['.', ' ']) => return Err(WindowsKeyError::Rewritten),
            name if dos_device_name(name) => return Err(WindowsKeyError::DevicePath),
            name => parts.push(name.to_ascii_lowercase()),
        }
    }
    Ok(WindowsKey { root, parts })
}

/// Whether Win32 opens component `name` as a DOS device: its base name
/// (before the first `.`, trailing spaces dropped) is `CON`, `PRN`, `AUX`,
/// `NUL`, `COM0`–`COM9`, `LPT0`–`LPT9`, the superscript `COM¹`–`LPT³`, or
/// `CONIN$`/`CONOUT$`, in any case (an extension counted on older Windows).
fn dos_device_name(name: &str) -> bool {
    let base = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    let upper = base.to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    let Some(number) = upper
        .strip_prefix("COM")
        .or_else(|| upper.strip_prefix("LPT"))
    else {
        return false;
    };
    matches!(
        number,
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
    )
}

/// `X:\rest`: the drive, folded, and the rest.
fn drive_root(text: &str) -> Option<(String, &str)> {
    let bytes = text.as_bytes();
    (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\')
        .then(|| (text[..2].to_ascii_lowercase(), &text[3..]))
}

/// `server\share\rest`: both present, neither holding a `:`, and the server
/// not `.` or `?`, a device namespace (`\\?\UNC\?\…`; Sonnet review of
/// fc9e83a4).
fn share_root(text: &str) -> Result<(String, &str), WindowsKeyError> {
    let mut pieces = text.splitn(3, '\\');
    let mut piece = || pieces.next().filter(|piece| !piece.is_empty());
    let (Some(server), Some(share)) = (piece(), piece()) else {
        return Err(WindowsKeyError::NotAbsolute);
    };
    if matches!(server, "." | "?") {
        return Err(WindowsKeyError::DevicePath);
    }
    if server.contains(':') || share.contains(':') {
        return Err(WindowsKeyError::StreamName);
    }
    if server.ends_with(['.', ' ']) || share.ends_with(['.', ' ']) {
        return Err(WindowsKeyError::Rewritten);
    }
    let root = format!("\\\\{server}\\{share}").to_ascii_lowercase();
    Ok((root, pieces.next().unwrap_or("")))
}

/// `text` after `prefix`, ignoring ASCII case.
fn strip_prefix_ascii<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// On Windows, an allow entry Windows would open under another name or that
/// can't be matched (review #16323 (4), #16388): `..` (refused everywhere), a
/// component ending in `.` or a space (Win32 strips both), a `:` after the
/// drive's (a stream), a device path, or no drive (`C:foo`, `\foo`).
fn windows_allow_entry_error(entry: &str) -> Option<&'static str> {
    let text = entry.trim().replace('/', "\\");
    let parts = || text.split('\\');
    if parts().any(|part| part == "..") {
        return Some("an allowed path must not contain `..`");
    }
    if parts().any(|part| part != "." && (part.ends_with('.') || part.ends_with(' '))) {
        return Some("a Windows allow entry may not end a name with a dot or a space");
    }
    if text == "~" || text.starts_with("~\\") {
        if parts().skip(1).any(dos_device_name) {
            return Some("a Windows allow entry may not be a device path or a device name");
        }
        return text
            .contains(':')
            .then_some("a Windows allow entry may not name a stream (a `:` after the drive's)");
    }
    match windows_key(&text) {
        Ok(_) => None,
        Err(WindowsKeyError::NotAbsolute) => {
            Some("an entry must be an absolute path with a drive or a share, or start with ~")
        }
        Err(WindowsKeyError::DevicePath) => {
            Some("a Windows allow entry may not be a device path or a device name")
        }
        Err(WindowsKeyError::Rewritten) => {
            Some("a Windows allow entry may not end a name with a dot or a space")
        }
        Err(WindowsKeyError::StreamName) => {
            Some("a Windows allow entry may not name a stream (a `:` after the drive's)")
        }
    }
}

/// review #16403: on Windows, an allow entry that names an existing place but
/// misses it only by the case of a non-ASCII letter gives the real spelling
/// to copy, for the warning. None elsewhere, for a share, or when the entry
/// matches.
pub fn allow_case_hint(entry: &str, home: Option<&Path>) -> Option<String> {
    if !cfg!(windows) {
        return None;
    }
    let path = entry_path(entry, home, false)?;
    // A share entry is never opened for a warning: that would reach its
    // server at load, and Windows offers a server the user's credentials
    // (Sonnet review of fc9e83a4). A mapped drive (`Z:\x`) or a junction to
    // a share on an entry's way still is: the user connected that drive or
    // made that link (review of 4553cc9b).
    if windows_key(path.to_str()?).ok()?.root.starts_with('\\') {
        return None;
    }
    let real = path.canonicalize().ok()?;
    case_hint(real.to_str()?, path.to_str()?)
}

/// The real spelling when `entry` misses `real` only by non-ASCII case.
fn case_hint(real: &str, entry: &str) -> Option<String> {
    let (real_key, entry_key) = (windows_key(real).ok()?, windows_key(entry).ok()?);
    let only_case = !real_key.starts_with(&entry_key)
        && real_key.root == entry_key.root
        && real_key.parts.len() == entry_key.parts.len()
        && real_key
            .parts
            .iter()
            .zip(&entry_key.parts)
            .all(|(a, b)| a.to_lowercase() == b.to_lowercase());
    only_case.then(|| match strip_prefix_ascii(real, "\\\\?\\UNC\\") {
        Some(share) => format!("\\\\{share}"),
        None => real.strip_prefix("\\\\?\\").unwrap_or(real).to_string(),
    })
}

/// Load the admin layer from `path`, verifying handle type, ownership, and
/// ancestor trust *before* reading or parsing any bytes (Bug 4).
pub fn load_admin_layer(path: &Path) -> AdminLayer {
    let untrusted = |blocked_prefixes: Vec<String>, reason: String| AdminLayer::Untrusted {
        blocked_prefixes,
        blocks_known: true,
        reason,
    };
    // There but unreadable, too large or malformed: its blocks are unknown,
    // so the guard falls back to the agent's folder (Sonnet review of
    // 78a1ad48, finding 1). A file only root may read is the usual cause.
    let unknown = |reason: String| AdminLayer::Untrusted {
        blocked_prefixes: Vec::new(),
        blocks_known: false,
        reason: format!(
            "{reason}; until it can be read, no file outside the agent's working directory is shared with the judge"
        ),
    };
    let (file, trust_result) = match open_and_verify_admin_file(path) {
        Ok(opened) => opened,
        Err(AdminOpenError::NotFound) => return AdminLayer::Absent,
        Err(AdminOpenError::Unreadable(reason)) => return unknown(reason),
    };
    let mut bytes = Vec::new();
    let read = {
        use std::io::Read;
        file.take(ADMIN_FILE_MAX_BYTES + 1).read_to_end(&mut bytes)
    };
    if let Err(error) = read {
        return unknown(format!("{} can't be read: {error}", path.display()));
    }
    if bytes.len() as u64 > ADMIN_FILE_MAX_BYTES {
        return unknown(format!("{} is larger than 64 KiB", path.display()));
    }
    let policy: AdminPathPolicy = match serde_json::from_slice(&bytes) {
        Ok(policy) => policy,
        Err(error) => return unknown(format!("{} can't be used: {error}", path.display())),
    };
    let valid_blocks: Vec<String> = policy
        .blocked_prefixes
        .iter()
        .filter(|entry| entry_error(entry, true).is_none())
        .cloned()
        .collect();
    let invalid = policy
        .blocked_prefixes
        .iter()
        .find_map(|entry| entry_error(entry, true).map(|error| (entry, error)))
        .or_else(|| {
            policy
                .allowed_prefixes
                .iter()
                .chain(&policy.user_allow_within)
                .find_map(|entry| allow_entry_error(entry, true).map(|error| (entry, error)))
        });
    if let Some((entry, error)) = invalid {
        return untrusted(
            valid_blocks,
            format!("{}: entry {entry:?}: {error}", path.display()),
        );
    }
    if let Err(reason) = trust_result {
        return untrusted(valid_blocks, format!("{}: {reason}", path.display()));
    }
    AdminLayer::Trusted(policy)
}

enum AdminOpenError {
    NotFound,
    Unreadable(String),
}

/// Open `path` component-by-component without following the leaf symlink or
/// blocking on a FIFO/device, and evaluate ownership/mode trust on the opened
/// file FD and every pinned ancestor dirfd *before* reading any bytes (Bug 4).
#[cfg(unix)]
fn open_and_verify_admin_file(
    path: &Path,
) -> Result<(std::fs::File, Result<(), String>), AdminOpenError> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::io::FromRawFd;

    const MAX_SYMLINK_HOPS: usize = 16;

    struct OwnedFd(libc::c_int);
    impl Drop for OwnedFd {
        fn drop(&mut self) {
            if self.0 >= 0 {
                // SAFETY: `self.0` is an owned file descriptor.
                unsafe { libc::close(self.0) };
            }
        }
    }

    fn fstat_fd(fd: libc::c_int) -> std::io::Result<libc::stat> {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is open and `st` is valid writable storage.
        if unsafe { libc::fstat(fd, &mut st) } != 0 {
            Err(std::io::Error::last_os_error())
        } else {
            Ok(st)
        }
    }

    fn check_stat_trust(place: &Path, st: &libc::stat, is_file: bool) -> Result<(), String> {
        if st.st_uid != 0 {
            return Err(format!("{} is not owned by root", place.display()));
        }
        if (st.st_mode & 0o022) != 0 {
            let what = if is_file {
                "the file"
            } else {
                "a folder above it"
            };
            return Err(format!(
                "{} ({what}) can be written by others than root",
                place.display()
            ));
        }
        Ok(())
    }

    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                AdminOpenError::Unreadable(format!("{} can't be read: {e}", path.display()))
            })?
            .join(path)
    };

    let root_c = CString::new("/").expect("slash has no NUL");
    // SAFETY: opening `/` read-only as a directory with CLOEXEC.
    let root_fd = unsafe {
        libc::open(
            root_c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(AdminOpenError::Unreadable(format!(
            "{} can't be read: {err}",
            path.display()
        )));
    }
    let mut dir_fd = OwnedFd(root_fd);
    let mut current_path = PathBuf::from("/");
    let mut trust_result: Result<(), String> = match fstat_fd(dir_fd.0) {
        Ok(st) => check_stat_trust(&current_path, &st, false),
        Err(err) => Err(format!(
            "{} can't be checked: {err}",
            current_path.display()
        )),
    };

    // Pending path components (resolved left-to-right; system symlinks on
    // intermediate directories like macOS `/etc -> /private/etc` expand inline
    // up to MAX_SYMLINK_HOPS while verifying every pinned dirfd).
    let mut queue: std::collections::VecDeque<std::ffi::OsString> = abs_path
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(name) => Some(name.to_os_string()),
            std::path::Component::ParentDir => Some(std::ffi::OsString::from("..")),
            _ => None,
        })
        .collect();

    if queue.is_empty() {
        return Err(AdminOpenError::Unreadable(format!(
            "{} is not a plain file",
            path.display()
        )));
    }

    let mut symlink_hops = 0usize;
    while queue.len() > 1 {
        let comp = queue.pop_front().expect("len > 1");
        if comp == ".." {
            // Re-open `..` relative to `dir_fd` cleanly.
            let dotdot = CString::new("..").expect("no NUL");
            let next_fd = unsafe {
                libc::openat(
                    dir_fd.0,
                    dotdot.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                )
            };
            if next_fd < 0 {
                let err = std::io::Error::last_os_error();
                return Err(AdminOpenError::Unreadable(format!(
                    "{} can't be read: {err}",
                    path.display()
                )));
            }
            dir_fd = OwnedFd(next_fd);
            current_path.pop();
            if trust_result.is_ok() {
                trust_result = match fstat_fd(dir_fd.0) {
                    Ok(st) => check_stat_trust(&current_path, &st, false),
                    Err(err) => Err(format!(
                        "{} can't be checked: {err}",
                        current_path.display()
                    )),
                };
            }
            continue;
        }
        let Ok(c_comp) = CString::new(comp.as_bytes()) else {
            return Err(AdminOpenError::Unreadable(format!(
                "{} contains an embedded NUL",
                path.display()
            )));
        };
        // SAFETY: `dir_fd.0` is an open directory fd; `c_comp` is NUL-terminated.
        let next_fd = unsafe {
            libc::openat(
                dir_fd.0,
                c_comp.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if next_fd >= 0 {
            dir_fd = OwnedFd(next_fd);
            current_path.push(&comp);
            if trust_result.is_ok() {
                trust_result = match fstat_fd(dir_fd.0) {
                    Ok(st) => check_stat_trust(&current_path, &st, false),
                    Err(err) => Err(format!(
                        "{} can't be checked: {err}",
                        current_path.display()
                    )),
                };
            }
            continue;
        }
        let err = std::io::Error::last_os_error();
        let errno = err.raw_os_error().unwrap_or(0);
        if errno == libc::ENOENT {
            return Err(AdminOpenError::NotFound);
        }
        if errno == libc::ELOOP || errno == libc::ENOTDIR {
            // Check whether this intermediate component is a symlink (e.g., macOS
            // `/etc -> private/etc` or `/var -> private/var`). Only a root-owned
            // symlink can preserve trust; non-root intermediate symlinks mark
            // trust failed so we still read safely without ever trusting them.
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    dir_fd.0,
                    c_comp.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                symlink_hops += 1;
                if symlink_hops > MAX_SYMLINK_HOPS {
                    return Err(AdminOpenError::Unreadable(format!(
                        "{} has too many symbolic links",
                        path.display()
                    )));
                }
                let link_place = current_path.join(&comp);
                if st.st_uid != 0 && trust_result.is_ok() {
                    trust_result = Err(format!("{} is not owned by root", link_place.display()));
                }
                let mut buf = vec![0u8; 4096];
                let len = unsafe {
                    libc::readlinkat(
                        dir_fd.0,
                        c_comp.as_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if len <= 0 || len as usize >= buf.len() {
                    return Err(AdminOpenError::Unreadable(format!(
                        "{} can't be read: symlink target invalid",
                        path.display()
                    )));
                }
                buf.truncate(len as usize);
                let target = PathBuf::from(std::ffi::OsStr::from_bytes(&buf));
                let target_comps: Vec<std::ffi::OsString> = target
                    .components()
                    .filter_map(|c| match c {
                        std::path::Component::Normal(n) => Some(n.to_os_string()),
                        std::path::Component::ParentDir => Some(std::ffi::OsString::from("..")),
                        _ => None,
                    })
                    .collect();
                for tc in target_comps.into_iter().rev() {
                    queue.push_front(tc);
                }
                if target.is_absolute() {
                    let reopened = unsafe {
                        libc::open(
                            root_c.as_ptr(),
                            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                        )
                    };
                    if reopened < 0 {
                        return Err(AdminOpenError::Unreadable(format!(
                            "{} can't be read: {}",
                            path.display(),
                            std::io::Error::last_os_error()
                        )));
                    }
                    dir_fd = OwnedFd(reopened);
                    current_path = PathBuf::from("/");
                }
                continue;
            }
        }
        return Err(AdminOpenError::Unreadable(format!(
            "{} can't be read: {err}",
            path.display()
        )));
    }

    // Final leaf component: inspect via fstatat(AT_SYMLINK_NOFOLLOW) BEFORE
    // opening so a FIFO, device, socket, directory, or symlink is never opened.
    let leaf = queue.pop_front().expect("leaf exists");
    let Ok(c_leaf) = CString::new(leaf.as_bytes()) else {
        return Err(AdminOpenError::Unreadable(format!(
            "{} contains an embedded NUL",
            path.display()
        )));
    };
    let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
    let pre_rc = unsafe {
        libc::fstatat(
            dir_fd.0,
            c_leaf.as_ptr(),
            &mut pre_st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if pre_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Err(AdminOpenError::NotFound);
        }
        return Err(AdminOpenError::Unreadable(format!(
            "{} can't be read: {err}",
            path.display()
        )));
    }
    if (pre_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(AdminOpenError::Unreadable(format!(
            "{}: is not a plain file",
            path.display()
        )));
    }

    // Open relative to the pinned parent dirfd with O_NOFOLLOW | O_NONBLOCK |
    // O_CLOEXEC | O_NOCTTY.
    // SAFETY: `dir_fd.0` is an open directory fd and `c_leaf` is NUL-terminated.
    let file_fd = unsafe {
        libc::openat(
            dir_fd.0,
            c_leaf.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC | libc::O_NOCTTY,
        )
    };
    if file_fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Err(AdminOpenError::NotFound);
        }
        return Err(AdminOpenError::Unreadable(format!(
            "{} can't be read: {err}",
            path.display()
        )));
    }
    // SAFETY: `file_fd` is a freshly opened owned file descriptor.
    let file = unsafe { std::fs::File::from_raw_fd(file_fd) };

    // Post-open fstat on the EXACT opened FD before any bytes are read!
    let post_st = fstat_fd(file_fd).map_err(|err| {
        AdminOpenError::Unreadable(format!("{} can't be checked: {err}", path.display()))
    })?;
    if (post_st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(AdminOpenError::Unreadable(format!(
            "{}: is not a plain file",
            path.display()
        )));
    }
    let file_place = current_path.join(&leaf);
    if trust_result.is_ok() {
        trust_result = check_stat_trust(&file_place, &post_st, true);
    }
    Ok((file, trust_result))
}

/// Windows: resolve relative paths against `current_dir`, walk component-by-component
/// from the volume root via `NtCreateFile(RootDirectory)` + `FILE_OPEN_REPARSE_POINT`
/// (preventing intermediate junction/symlink races and UNC/device opens), verify
/// `GetFileType == FILE_TYPE_DISK`, reject reparse points via `FileAttributeTagInfo`,
/// and verify owner + DACL on every pinned ancestor directory handle and the opened
/// leaf file handle via `GetSecurityInfo` *before* reading any bytes (Bug 4).
#[cfg(windows)]
fn open_and_verify_admin_file(
    path: &Path,
) -> Result<(std::fs::File, Result<(), String>), AdminOpenError> {
    use std::ffi::{OsStr, OsString};
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::path::{Component, Prefix};
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, GENERIC_ALL, GENERIC_WRITE, HANDLE,
        INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, GetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation,
        DACL_SECURITY_INFORMATION, GetAce, GetAclInformation, INHERIT_ONLY_ACE, IsValidSid,
        OWNER_SECURITY_INFORMATION, PSID,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, FileAttributeTagInfo, GetFileInformationByHandleEx, GetFileType,
        OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::SystemServices::{
        ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE,
    };

    const WRITE_MASK: u32 = FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_WRITE
        | GENERIC_ALL;

    const NATIVE_FILE_OPEN: u32 = 1;
    const NATIVE_FILE_DIRECTORY_FILE: u32 = 1;
    const NATIVE_FILE_NON_DIRECTORY_FILE: u32 = 0x40;
    const NATIVE_FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
    const NATIVE_FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const NATIVE_OBJ_CASE_INSENSITIVE: u32 = 0x40;

    #[repr(C)]
    struct NativeUnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *mut u16,
    }

    #[repr(C)]
    struct NativeObjectAttributes {
        length: u32,
        root_directory: HANDLE,
        object_name: *mut NativeUnicodeString,
        attributes: u32,
        security_descriptor: *mut std::ffi::c_void,
        security_quality_of_service: *mut std::ffi::c_void,
    }

    #[repr(C)]
    struct NativeIoStatusBlock {
        status: isize,
        information: usize,
    }

    #[link(name = "ntdll")]
    unsafe extern "system" {
        #[link_name = "NtCreateFile"]
        fn nt_create_file(
            file_handle: *mut HANDLE,
            desired_access: u32,
            object_attributes: *mut NativeObjectAttributes,
            io_status_block: *mut NativeIoStatusBlock,
            allocation_size: *const i64,
            file_attributes: u32,
            share_access: u32,
            create_disposition: u32,
            create_options: u32,
            ea_buffer: *const std::ffi::c_void,
            ea_length: u32,
        ) -> i32;
        #[link_name = "RtlNtStatusToDosError"]
        fn rtl_nt_status_to_dos_error(status: i32) -> u32;
    }

    fn sid_string(sid: PSID) -> Option<String> {
        if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
            return None;
        }
        let mut ptr: *mut u16 = std::ptr::null_mut();
        // SAFETY: `sid` is a valid Windows SID returned by GetSecurityInfo/GetAce.
        if unsafe { ConvertSidToStringSidW(sid, &mut ptr) } == 0 || ptr.is_null() {
            return None;
        }
        let mut len = 0usize;
        while unsafe { *ptr.add(len) } != 0 {
            len += 1;
        }
        let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
        let text = String::from_utf16_lossy(slice);
        unsafe { LocalFree(ptr.cast()) };
        Some(text)
    }

    fn is_trusted_admin_sid(sid: &str) -> bool {
        // SYSTEM, BUILTIN\Administrators, or TrustedInstaller.
        sid == "S-1-5-18" || sid == "S-1-5-32-544" || sid.starts_with("S-1-5-80-")
    }

    fn verify_disk_and_attributes(
        handle: HANDLE,
        place: &Path,
        expect_directory: bool,
    ) -> Result<(), AdminOpenError> {
        // Reject named pipes, character devices, and sockets before reading anything.
        if unsafe { GetFileType(handle) } != FILE_TYPE_DISK {
            return Err(AdminOpenError::Unreadable(format!(
                "{}: is not a disk file or directory",
                place.display()
            )));
        }
        let mut tag: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileAttributeTagInfo,
                (&mut tag as *mut FILE_ATTRIBUTE_TAG_INFO).cast(),
                size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
            )
        } == 0
        {
            return Err(AdminOpenError::Unreadable(format!(
                "{} attribute check failed: {}",
                place.display(),
                std::io::Error::last_os_error()
            )));
        }
        if (tag.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(AdminOpenError::Unreadable(format!(
                "{}: is a reparse point",
                place.display()
            )));
        }
        let is_dir = (tag.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
        if expect_directory && !is_dir {
            return Err(AdminOpenError::Unreadable(format!(
                "{}: is not a directory",
                place.display()
            )));
        }
        if !expect_directory && is_dir {
            return Err(AdminOpenError::Unreadable(format!(
                "{}: is not a plain file",
                place.display()
            )));
        }
        Ok(())
    }

    fn verify_handle_dacl(handle: HANDLE, place: &Path, is_file: bool) -> Result<(), String> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        // SAFETY: `handle` is an open file or directory handle with READ_CONTROL.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                std::ptr::null_mut(),
                &mut dacl,
                std::ptr::null_mut(),
                &mut sd,
            )
        };
        if status != 0 {
            if !sd.is_null() {
                unsafe { LocalFree(sd) };
            }
            return Err(format!(
                "{} security info failed: error {status}",
                place.display()
            ));
        }
        let result = (|| {
            let owner_sid = sid_string(owner)
                .ok_or_else(|| format!("{} owner SID unreadable", place.display()))?;
            if !is_trusted_admin_sid(&owner_sid) {
                return Err(format!(
                    "{} is not owned by SYSTEM or Administrators ({owner_sid})",
                    place.display()
                ));
            }
            if dacl.is_null() {
                return Err(format!(
                    "{} has a NULL DACL (world-writable)",
                    place.display()
                ));
            }
            let mut info: ACL_SIZE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe {
                GetAclInformation(
                    dacl,
                    (&mut info as *mut ACL_SIZE_INFORMATION).cast(),
                    size_of::<ACL_SIZE_INFORMATION>() as u32,
                    AclSizeInformation,
                )
            } == 0
            {
                return Err(format!("{} DACL inspection failed", place.display()));
            }
            for index in 0..info.AceCount {
                let mut ace = std::ptr::null_mut();
                if unsafe { GetAce(dacl, index, &mut ace) } == 0 || ace.is_null() {
                    return Err(format!("{} DACL ACE {index} unreadable", place.display()));
                }
                let header = unsafe { &*ace.cast::<ACE_HEADER>() };
                if (header.AceFlags & INHERIT_ONLY_ACE as u8) != 0 {
                    continue;
                }
                let ace_type = u32::from(header.AceType);
                if ace_type == ACCESS_DENIED_ACE_TYPE {
                    continue;
                }
                if ace_type != ACCESS_ALLOWED_ACE_TYPE {
                    return Err(format!(
                        "{} has an unsupported ACE type {ace_type}",
                        place.display()
                    ));
                }
                if usize::from(header.AceSize) < size_of::<ACCESS_ALLOWED_ACE>() {
                    return Err(format!(
                        "{} has a truncated ACCESS_ALLOWED_ACE",
                        place.display()
                    ));
                }
                let allowed = unsafe { &*ace.cast::<ACCESS_ALLOWED_ACE>() };
                if (allowed.Mask & WRITE_MASK) != 0 {
                    let sid_ptr =
                        std::ptr::addr_of!(allowed.SidStart).cast::<std::ffi::c_void>() as PSID;
                    let trustee = sid_string(sid_ptr).unwrap_or_default();
                    if !is_trusted_admin_sid(&trustee) {
                        let what = if is_file {
                            "the file"
                        } else {
                            "a folder above it"
                        };
                        return Err(format!(
                            "{} ({what}) grants write access to non-admin SID {trustee}",
                            place.display()
                        ));
                    }
                }
            }
            Ok(())
        })();
        if !sd.is_null() {
            unsafe { LocalFree(sd) };
        }
        result
    }

    fn open_relative_component(
        parent: HANDLE,
        name: &OsStr,
        open_as_dir: bool,
        display_path: &Path,
    ) -> Result<std::fs::File, AdminOpenError> {
        let mut wide: Vec<u16> = name.encode_wide().collect();
        if wide.is_empty()
            || wide
                .iter()
                .any(|unit| matches!(*unit, 0 | 0x2f | 0x5c | 0x3a))
        {
            return Err(AdminOpenError::Unreadable(format!(
                "{} contains an invalid Windows filename component",
                display_path.display()
            )));
        }
        let length = wide
            .len()
            .checked_mul(size_of::<u16>())
            .and_then(|bytes| u16::try_from(bytes).ok())
            .ok_or_else(|| {
                AdminOpenError::Unreadable(format!(
                    "{} path component is too long",
                    display_path.display()
                ))
            })?;
        let maximum_length = length.checked_add(size_of::<u16>() as u16).ok_or_else(|| {
            AdminOpenError::Unreadable(format!(
                "{} path component is too long",
                display_path.display()
            ))
        })?;
        wide.push(0);

        let mut object_name = NativeUnicodeString {
            length,
            maximum_length,
            buffer: wide.as_mut_ptr(),
        };
        let mut attributes = NativeObjectAttributes {
            length: size_of::<NativeObjectAttributes>() as u32,
            root_directory: parent,
            object_name: &mut object_name,
            attributes: NATIVE_OBJ_CASE_INSENSITIVE,
            security_descriptor: std::ptr::null_mut(),
            security_quality_of_service: std::ptr::null_mut(),
        };
        let mut io_status = NativeIoStatusBlock {
            status: 0,
            information: 0,
        };
        let mut handle: HANDLE = std::ptr::null_mut();

        let (desired_access, create_type) = if open_as_dir {
            (
                FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                NATIVE_FILE_DIRECTORY_FILE,
            )
        } else {
            (
                FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
                NATIVE_FILE_NON_DIRECTORY_FILE,
            )
        };

        // SAFETY: `parent` is a live pinned directory handle; `wide` and
        // `object_name` stay alive for the call; `NATIVE_FILE_OPEN_REPARSE_POINT`
        // prevents following any swapped junction or symlink.
        let status = unsafe {
            nt_create_file(
                &mut handle,
                desired_access,
                &mut attributes,
                &mut io_status,
                std::ptr::null(),
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                NATIVE_FILE_OPEN,
                create_type | NATIVE_FILE_SYNCHRONOUS_IO_NONALERT | NATIVE_FILE_OPEN_REPARSE_POINT,
                std::ptr::null(),
                0,
            )
        };
        if status < 0 {
            let dos_error = unsafe { rtl_nt_status_to_dos_error(status) };
            if matches!(dos_error, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                return Err(AdminOpenError::NotFound);
            }
            let err = std::io::Error::from_raw_os_error(dos_error as i32);
            return Err(AdminOpenError::Unreadable(format!(
                "{} can't be read: {err}",
                display_path.display()
            )));
        }
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            return Err(AdminOpenError::Unreadable(format!(
                "{} returned an invalid Windows handle",
                display_path.display()
            )));
        }
        // SAFETY: `NtCreateFile` returned an owned Win32 handle.
        Ok(unsafe { std::fs::File::from_raw_handle(handle.cast()) })
    }

    if path.as_os_str().encode_wide().any(|u| u == 0) {
        return Err(AdminOpenError::Unreadable(format!(
            "{} contains an embedded NUL",
            path.display()
        )));
    }

    // Resolve relative paths against `current_dir` so every ancestor directory
    // from the volume root down to the leaf is pinned and DACL-verified.
    let abs_path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| {
                AdminOpenError::Unreadable(format!("{} can't be read: {e}", path.display()))
            })?
            .join(path)
    };
    if abs_path.as_os_str().encode_wide().any(|u| u == 0) {
        return Err(AdminOpenError::Unreadable(format!(
            "{} contains an embedded NUL",
            path.display()
        )));
    }

    let mut components = abs_path.components();
    let drive = match components.next() {
        Some(Component::Prefix(prefix)) => match prefix.kind() {
            Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => char::from(drive),
            _ => {
                return Err(AdminOpenError::Unreadable(format!(
                    "{}: unsupported or non-local Windows path prefix",
                    path.display()
                )));
            }
        },
        _ => {
            return Err(AdminOpenError::Unreadable(format!(
                "{}: expected absolute local Windows path",
                path.display()
            )));
        }
    };
    if !matches!(components.next(), Some(Component::RootDir)) {
        return Err(AdminOpenError::Unreadable(format!(
            "{}: expected root directory after drive prefix",
            path.display()
        )));
    }

    let mut normal_parts: Vec<OsString> = Vec::new();
    for comp in components {
        match comp {
            Component::Normal(name) => normal_parts.push(name.to_os_string()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(AdminOpenError::Unreadable(format!(
                    "{}: parent directory traversal is not permitted",
                    path.display()
                )));
            }
            _ => {
                return Err(AdminOpenError::Unreadable(format!(
                    "{}: unexpected Windows path component",
                    path.display()
                )));
            }
        }
    }
    if normal_parts.is_empty() {
        return Err(AdminOpenError::Unreadable(format!(
            "{}: is not a plain file",
            path.display()
        )));
    }

    let root_prefix = format!("\\\\?\\{drive}:\\");
    let mut current_path = PathBuf::from(format!("{drive}:\\"));
    let mut root_wide: Vec<u16> = OsStr::new(&root_prefix).encode_wide().collect();
    root_wide.push(0);

    // SAFETY: `root_wide` is NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT`
    // refuses a reparse point at the volume root.
    let root_handle = unsafe {
        CreateFileW(
            root_wide.as_ptr(),
            FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if root_handle.is_null() || root_handle == INVALID_HANDLE_VALUE {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error().map(|c| c as u32),
            Some(ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND)
        ) {
            return Err(AdminOpenError::NotFound);
        }
        return Err(AdminOpenError::Unreadable(format!(
            "{} can't be read: {err}",
            path.display()
        )));
    }
    // SAFETY: `root_handle` is an owned Win32 handle.
    let mut current = unsafe { std::fs::File::from_raw_handle(root_handle.cast()) };
    verify_disk_and_attributes(current.as_raw_handle() as HANDLE, &current_path, true)?;
    let mut trust_result =
        verify_handle_dacl(current.as_raw_handle() as HANDLE, &current_path, false);

    let last_idx = normal_parts.len() - 1;
    for part in &normal_parts[..last_idx] {
        current_path.push(part);
        let child =
            open_relative_component(current.as_raw_handle() as HANDLE, part, true, &current_path)?;
        verify_disk_and_attributes(child.as_raw_handle() as HANDLE, &current_path, true)?;
        if trust_result.is_ok() {
            trust_result =
                verify_handle_dacl(child.as_raw_handle() as HANDLE, &current_path, false);
        }
        current = child;
    }

    let leaf = &normal_parts[last_idx];
    current_path.push(leaf);
    let file = open_relative_component(
        current.as_raw_handle() as HANDLE,
        leaf,
        false,
        &current_path,
    )?;
    let raw_handle = file.as_raw_handle() as HANDLE;
    verify_disk_and_attributes(raw_handle, &current_path, false)?;
    if trust_result.is_ok() {
        trust_result = verify_handle_dacl(raw_handle, &current_path, true);
    }
    Ok((file, trust_result))
}

#[cfg(not(any(unix, windows)))]
fn open_and_verify_admin_file(
    path: &Path,
) -> Result<(std::fs::File, Result<(), String>), AdminOpenError> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(AdminOpenError::NotFound),
        Err(e) => {
            return Err(AdminOpenError::Unreadable(format!(
                "{} can't be read: {e}",
                path.display()
            )));
        }
    };
    if !meta.file_type().is_file() {
        return Err(AdminOpenError::Unreadable(format!(
            "{}: is not a plain file",
            path.display()
        )));
    }
    let file = std::fs::File::open(path).map_err(|e| {
        AdminOpenError::Unreadable(format!("{} can't be read: {e}", path.display()))
    })?;
    Ok((
        file,
        Err("the owner and access check for this platform is not available yet".into()),
    ))
}

/// What the trust check reads of one place: length, modification time (ns),
/// inode, owner and mode.
type PlaceKey = (u64, u128, u64, u32, u32);

/// The file and every folder above it, so the cache reloads when the file
/// changes or a folder's owner or mode does (Sonnet review of 78a1ad48,
/// finding 5).
type FileKey = Vec<PlaceKey>;

/// The last admin file loaded: its place, its key, and the layer.
type Cached = (PathBuf, Option<FileKey>, AdminLayer);

fn place_key(metadata: &std::fs::Metadata) -> PlaceKey {
    let modified = metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map_or(0, |since| since.as_nanos());
    #[cfg(unix)]
    let (inode, owner, mode) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.ino(), metadata.uid(), metadata.mode())
    };
    #[cfg(not(unix))]
    let (inode, owner, mode) = (0, 0, 0);
    (metadata.len(), modified, inode, owner, mode)
}

fn file_key(path: &Path) -> Option<FileKey> {
    let own = std::fs::symlink_metadata(path).ok()?;
    // What the path opens, followed (a dangling link's target appearing
    // later changes the key; Sonnet review of the second fix round).
    let opened = std::fs::metadata(path).map_or((0, 0, 0, 0, 0), |found| place_key(&found));
    let real = path.canonicalize().unwrap_or_else(|_| path.to_path_buf());
    // The resolved file itself too (a link's target), then its folders.
    let folders = real
        .ancestors()
        .map(|place| std::fs::metadata(place).map_or((0, 0, 0, 0, 0), |found| place_key(&found)));
    Some(
        [place_key(&own), opened]
            .into_iter()
            .chain(folders)
            .collect(),
    )
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// The admin layer at this platform's place, reloaded when the file changes.
pub fn admin_layer() -> AdminLayer {
    match admin_file_path() {
        Some(path) => admin_layer_at(&path),
        None => AdminLayer::Absent,
    }
}

/// The admin layer at `path`, cached by [`file_key`]. On a miss the file is
/// always loaded: only a missing file is no layer, and a folder the proxy
/// can't search (EACCES) leaves the blocks unknown, never absent (Sonnet
/// review of 8b152218, finding 1).
fn admin_layer_at(path: &Path) -> AdminLayer {
    let path = path.to_path_buf();
    let key = file_key(&path);
    let mut cache = CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((cached_path, cached_key, layer)) = cache.as_ref()
        && *cached_path == path
        && *cached_key == key
        && key.is_some()
    {
        return layer.clone();
    }
    let layer = load_admin_layer(&path);
    *cache = Some((path, key, layer.clone()));
    layer
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join(ADMIN_FILE_NAME);
        std::fs::write(&path, text).unwrap();
        path
    }

    #[test]
    fn a_missing_file_is_no_admin_layer() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            load_admin_layer(&dir.path().join(ADMIN_FILE_NAME)),
            AdminLayer::Absent
        );
        assert_eq!(AdminLayer::Absent.user_allows(), UserAllows::Anywhere);
    }

    /// A test folder is the user's own, so the file is never trusted here:
    /// its valid blocks apply, its allows don't, and user allows are off.
    #[test]
    fn a_file_in_a_user_folder_is_untrusted_and_keeps_its_blocks() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(
            dir.path(),
            r#"{"blocked_prefixes": ["/srv/vault"], "allowed_prefixes": ["/srv/open"], "allow_user_allowlist": true}"#,
        );
        let layer = load_admin_layer(&path);
        assert_eq!(layer.blocked(), ["/srv/vault".to_string()]);
        assert!(layer.allowed().is_empty());
        assert_eq!(layer.user_allows(), UserAllows::Never);
        assert!(
            layer
                .warning()
                .is_some_and(|reason| reason.contains("root"))
        );
    }

    #[test]
    fn a_malformed_file_or_a_tilde_entry_turns_user_allows_off() {
        let dir = tempfile::tempdir().unwrap();
        for text in [
            "{not json",
            r#"{"unknown_field": 1}"#,
            r#"{"blocked_prefixes": ["~/x"]}"#,
            r#"{"allowed_prefixes": ["relative/x"]}"#,
            r#"{"user_allow_within": [""]}"#,
        ] {
            let layer = load_admin_layer(&write(dir.path(), text));
            assert_eq!(layer.user_allows(), UserAllows::Never, "{text}");
            assert!(layer.allowed().is_empty(), "{text}");
            assert!(layer.warning().is_some(), "{text}");
            // Only a file that doesn't parse leaves the blocks unknown.
            assert_eq!(
                layer.blocks_unknown(),
                text.starts_with("{not") || text.contains("unknown_field"),
                "{text}"
            );
        }
    }

    /// Sonnet review of 78a1ad48, finding 1: a file that is there but can't
    /// be read (a root-only 0600 file) or is too large leaves the admin's
    /// blocks unknown; never the same as no file.
    #[cfg(unix)]
    #[test]
    fn an_unreadable_or_oversized_file_leaves_the_blocks_unknown() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let large = format!(
            r#"{{"blocked_prefixes": ["/srv/vault"]}}{}"#,
            " ".repeat(ADMIN_FILE_MAX_BYTES as usize)
        );
        let layer = load_admin_layer(&write(dir.path(), &large));
        assert!(layer.blocks_unknown());
        assert_eq!(layer.user_allows(), UserAllows::Never);
        let path = write(dir.path(), r#"{"blocked_prefixes": ["/srv/vault"]}"#);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads any file: the row only means something as a user.
        if std::fs::read(&path).is_err() {
            let layer = load_admin_layer(&path);
            assert!(layer.blocks_unknown());
            assert!(
                layer
                    .warning()
                    .is_some_and(|reason| reason.contains("outside the agent's working directory"))
            );
        } else {
            eprintln!("skipped the 0000 file row: this test runs as root");
        }
        let readable = tempfile::tempdir().unwrap();
        let layer = load_admin_layer(&write(
            readable.path(),
            r#"{"blocked_prefixes": ["/srv/vault"]}"#,
        ));
        assert!(!layer.blocks_unknown());
    }

    /// Sonnet review of 8b152218, finding 1: a folder the proxy can't search
    /// (root 0700 `/etc/modelwarden`) leaves the blocks unknown through the
    /// cached path too; only a missing file is no layer.
    #[cfg(unix)]
    #[test]
    fn an_unsearchable_folder_is_not_a_missing_file() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("modelwarden");
        std::fs::create_dir(&folder).unwrap();
        let path = write(&folder, r#"{"blocked_prefixes": ["/srv/vault"]}"#);
        assert_eq!(
            admin_layer_at(&dir.path().join("none").join(ADMIN_FILE_NAME)),
            AdminLayer::Absent
        );
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
        let searchable = std::fs::symlink_metadata(&path).is_ok();
        let layer = admin_layer_at(&path);
        std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
        if searchable {
            eprintln!("skipped the unsearchable folder row: this test runs as root");
        } else {
            assert!(layer.blocks_unknown(), "{layer:?}");
            assert_eq!(layer.user_allows(), UserAllows::Never);
        }
    }

    /// Sonnet review of 8b152218, finding 3: an admin block with `..` stays
    /// a block; an allow with `..` makes the file untrusted.
    #[test]
    fn an_admin_block_keeps_its_dots_and_an_allow_refuses_them() {
        let dir = tempfile::tempdir().unwrap();
        let layer = load_admin_layer(&write(
            dir.path(),
            r#"{"blocked_prefixes": ["/srv/a/../vault"]}"#,
        ));
        assert_eq!(layer.blocked(), ["/srv/a/../vault".to_string()]);
        assert!(layer.warning().is_some_and(|reason| !reason.contains("..")));
        let layer = load_admin_layer(&write(
            dir.path(),
            r#"{"blocked_prefixes": ["/srv/vault"], "allowed_prefixes": ["/srv/a/../open"]}"#,
        ));
        assert_eq!(layer.blocked(), ["/srv/vault".to_string()]);
        assert!(layer.warning().is_some_and(|reason| reason.contains("..")));
    }

    /// Sonnet review of 8b152218, finding 2: links are followed hop by hop,
    /// so a system link into a user's folder stops counting once the user
    /// swaps that folder for a link of their own. A test can't make a
    /// root-owned link, so links named `sys-*` stand in for them.
    #[cfg(unix)]
    #[test]
    fn a_system_link_into_a_users_swapped_folder_stops_counting() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let system = |link: &Path, _: &std::fs::Metadata| {
            link.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("sys-"))
        };
        std::fs::create_dir_all(base.join("user/p")).unwrap();
        std::fs::create_dir_all(base.join("store")).unwrap();
        std::os::unix::fs::symlink(base.join("user/p"), base.join("sys-p")).unwrap();
        assert_eq!(
            resolve_through_links(&base.join("sys-p"), &system),
            Some(base.join("user/p"))
        );
        std::fs::remove_dir(base.join("user/p")).unwrap();
        std::os::unix::fs::symlink(base.join("store"), base.join("user/p")).unwrap();
        assert_eq!(resolve_through_links(&base.join("sys-p"), &system), None);
        // A relative system link with `..` in its target resolves physically.
        std::os::unix::fs::symlink("../store", base.join("user/sys-up")).unwrap();
        assert_eq!(
            resolve_through_links(&base.join("user/sys-up"), &system),
            Some(base.join("store"))
        );
        // An absolute target starts again at the root, and `..` after a link
        // climbs from where the link lands.
        std::fs::create_dir_all(base.join("deep/inner")).unwrap();
        std::os::unix::fs::symlink(base.join("deep/inner"), base.join("sys-abs")).unwrap();
        assert_eq!(
            resolve_through_links(&base.join("sys-abs/.."), &system),
            Some(base.join("deep"))
        );
        // A missing last part and a loop resolve to nothing.
        assert_eq!(
            resolve_through_links(&base.join("sys-abs/none"), &system),
            None
        );
        std::os::unix::fs::symlink(base.join("sys-loop-b"), base.join("sys-loop-a")).unwrap();
        std::os::unix::fs::symlink(base.join("sys-loop-a"), base.join("sys-loop-b")).unwrap();
        assert_eq!(
            resolve_through_links(&base.join("sys-loop-a"), &system),
            None
        );
        // The production rule: a link this test's user owns is never a system
        // one (as root the link is root's, so the row has nothing to show).
        use std::os::unix::fs::MetadataExt;
        if std::fs::symlink_metadata(base.join("sys-abs"))
            .unwrap()
            .uid()
            != 0
        {
            assert_eq!(system_resolved(&base.join("sys-abs")), None);
        }
    }

    /// Sonnet review of 78a1ad48, finding 2: an entry through a link the user
    /// owns counts only as written, so swapping the link moves nothing; a
    /// folder named directly still covers its files.
    #[cfg(unix)]
    #[test]
    fn an_entry_through_a_users_own_link_counts_as_written() {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        std::fs::create_dir_all(base.join("real")).unwrap();
        std::os::unix::fs::symlink(base.join("real"), base.join("link")).unwrap();
        let through_link = vec![base.join("link").display().to_string()];
        let direct = vec![base.join("real").display().to_string()];
        let file = base.join("real/a.txt");
        assert!(allows_covering(&file, &through_link, None, false).is_empty());
        assert!(!allows_covering(&file, &direct, None, false).is_empty());
    }

    #[test]
    fn a_trusted_layer_decides_where_user_allows_apply() {
        let within = vec!["/srv/projects".to_string()];
        let layer = |allow: bool, within: Vec<String>| {
            AdminLayer::Trusted(AdminPathPolicy {
                allow_user_allowlist: allow,
                user_allow_within: within,
                ..Default::default()
            })
        };
        assert_eq!(layer(false, Vec::new()).user_allows(), UserAllows::Never);
        assert_eq!(layer(true, Vec::new()).user_allows(), UserAllows::Anywhere);
        let scoped = layer(true, within.clone());
        assert_eq!(scoped.user_allows(), UserAllows::Within(&within));
        assert!(super::within(Path::new("/srv/projects/a/b.txt"), &within));
        assert!(!super::within(Path::new("/srv/other/b.txt"), &within));
    }

    #[test]
    fn entries_are_absolute_or_tilde_and_broad_allows_are_named() {
        assert!(entry_error("", false).is_some());
        assert!(entry_error("relative/x", false).is_some());
        assert!(entry_error("~/x", false).is_none());
        assert!(entry_error("~/x", true).is_some());
        assert!(entry_error("/srv/x", true).is_none());
        // `..`: refused in an allow, kept in a block (it matches every form).
        assert!(allow_entry_error("/srv/a/../b", false).is_some());
        assert!(allow_entry_error("~/a/../b", false).is_some());
        assert!(entry_error("/srv/a/../b", true).is_none());
        assert!(allow_entry_error("/srv/x", false).is_none());
        let home = Path::new("/home/fixture");
        for broad in ["/", "~", "/home/fixture", "/home/fixture/", "/home"] {
            assert!(broad_allow(broad, Some(home)), "{broad}");
        }
        for narrow in ["/srv", "~/.ssh", "/home/fixture/x"] {
            assert!(!broad_allow(narrow, Some(home)), "{narrow}");
        }
    }

    /// Owner #20126: each `judge.read_lists` section is checked by its own
    /// OS's spelling, whatever OS the proxy runs on.
    #[test]
    fn per_os_entries_are_checked_by_their_own_spelling() {
        use crate::config::ClientOs;
        assert!(block_entry_error_for(r"C:\Users\me\Vault", ClientOs::Windows).is_none());
        assert!(block_entry_error_for(r"\\server\share\x", ClientOs::Windows).is_none());
        assert!(block_entry_error_for("~/x", ClientOs::Windows).is_none());
        assert!(block_entry_error_for("relative", ClientOs::Windows).is_some());
        assert!(block_entry_error_for("", ClientOs::Windows).is_some());
        assert!(allow_entry_error_for(r"C:\Users\me\Notes", ClientOs::Windows).is_none());
        assert!(allow_entry_error_for(r"C:\Users\me\..\x", ClientOs::Windows).is_some());
        for os in [ClientOs::Linux, ClientOs::Macos] {
            assert!(block_entry_error_for("/srv/x", os).is_none(), "{os:?}");
            assert!(block_entry_error_for("~/x", os).is_none(), "{os:?}");
            assert!(block_entry_error_for(r"C:\x", os).is_some(), "{os:?}");
            assert!(allow_entry_error_for("/srv/open", os).is_none(), "{os:?}");
            assert!(allow_entry_error_for("/srv/a/../b", os).is_some(), "{os:?}");
            assert!(allow_entry_error_for("  ", os).is_some(), "{os:?}");
        }
    }

    /// Owner #20126: a refused allow entry in another OS's section names its
    /// section, and refuses the configuration like a host one.
    #[test]
    fn the_configuration_names_the_section_of_a_bad_allow_entry() {
        use crate::config::ClientOs;
        let other = ClientOs::ALL
            .into_iter()
            .find(|os| *os != ClientOs::host())
            .unwrap();
        let mut config = crate::config::ModelWardenConfig::default_valid();
        config.judge.read_lists.get_mut(other).allowed_prefixes = vec!["relative/x".into()];
        let error = crate::config::validate_config(&config)
            .unwrap_err()
            .to_string();
        let key = format!("judge.read_lists.{}.allowed_prefixes", other.as_str());
        assert!(error.contains(&key), "{error}");
    }

    /// review #16323 (5): an empty or relative allow entry is refused when the
    /// configuration is validated; a block entry only warns, so an existing
    /// configuration still loads.
    #[test]
    fn the_configuration_refuses_a_relative_allow_entry() {
        let config = |blocked: &[&str], allowed: &[&str]| {
            let mut config = crate::config::ModelWardenConfig::default_valid();
            config.judge.read_lists.host_mut().blocked_prefixes =
                blocked.iter().map(|s| s.to_string()).collect();
            config.judge.read_lists.host_mut().allowed_prefixes =
                allowed.iter().map(|s| s.to_string()).collect();
            crate::config::validate_config(&config)
        };
        assert!(config(&[], &["~/notes", "/srv/open", "/"]).is_ok());
        let block_err = config(&["relative/x", ""], &[]).unwrap_err().to_string();
        assert!(block_err.contains("blocked_prefixes"), "{block_err}");
        for bad in ["relative/x", "", "  ", "/srv/a/../b"] {
            let error = config(&[], &[bad]).unwrap_err().to_string();
            assert!(
                error.contains(".allowed_prefixes entry"),
                "{bad:?}: {error}"
            );
        }
    }

    /// An allow covers the real file only: an entry's own folder and what is
    /// under it, never a sibling that merely starts with the same text.
    #[test]
    fn an_allow_covers_by_whole_components() {
        let entries = vec!["/srv/open".to_string(), "~/notes".to_string()];
        let home = Path::new("/home/fixture");
        assert!(
            !allows_covering(Path::new("/srv/open/a.txt"), &entries, Some(home), false).is_empty()
        );
        assert!(
            allows_covering(Path::new("/srv/opener/a.txt"), &entries, Some(home), false).is_empty()
        );
        // Exactly, never folding case (Sonnet review of 78a1ad48, finding 4).
        assert!(
            allows_covering(Path::new("/srv/Open/a.txt"), &entries, Some(home), false).is_empty()
        );
        assert!(
            !allows_covering(
                Path::new("/home/fixture/notes/x"),
                &entries,
                Some(home),
                false
            )
            .is_empty()
        );
        assert!(
            allows_covering(
                Path::new("/home/fixture/notes/x"),
                &entries,
                Some(home),
                true
            )
            .is_empty()
        );
    }

    /// reviewer's Windows rows (#16384, #16396, #16397; review #16388, #16403;
    /// review #16385), pinned on every platform: does entry form `entry` cover
    /// the real path `real` on Windows?
    #[test]
    fn a_windows_allow_matches_by_its_key() {
        let covers = |real: &str, entry: &str| covers_on(Path::new(real), Path::new(entry), true);
        // 1-3: ASCII case, the `\\?\` prefix on both sides, `/` separators.
        assert!(covers(r"\\?\C:\Users\me\PROJ\a.txt", r"c:\users\me\proj"));
        assert!(covers(r"\\?\C:\x\a", r"\\?\C:\x"));
        assert!(covers(r"\\?\C:\x\a", "C:/x"));
        assert!(covers(r"\\?\C:\x", r"C:\x\"));
        // 4, 5: whole components; another drive.
        assert!(!covers(r"\\?\C:\project\x", r"C:\proj"));
        assert!(!covers(r"\\?\D:\x\a", r"C:\x"));
        // 6: a share; another share of the same server.
        assert!(covers(r"\\?\UNC\srv\share\x", r"\\srv\share"));
        assert!(covers(r"\\?\unc\SRV\Share\x", r"\\srv\share\X"));
        assert!(!covers(r"\\?\UNC\srv\share\x", r"\\srv\other"));
        // 7: a stream has no key, so nothing covers it.
        assert!(!covers(r"\\?\C:\x\a.txt:secret", r"C:\x"));
        assert!(!covers(r"\\?\C:\x\a.txt::$DATA", r"C:\x"));
        assert!(!covers(r"C:\x\a.txt:secret", r"C:\x"));
        // 9a-9c: ASCII letters fold, other letters compare exactly.
        assert!(covers(r"\\?\C:\ABC\f", r"c:\abc"));
        assert!(!covers(r"\\?\C:\ÄBC\f", r"c:\äbc"));
        assert!(covers(r"\\?\C:\ÄBC\f", r"c:\ÄBC"));
        // 11: an 8.3 name is another spelling: no match, it fails safe.
        assert!(!covers(r"\\?\C:\Progra~1\f", r"C:\Program Files"));
        // 12: a mapped drive's real path is its share.
        assert!(!covers(r"\\?\UNC\srv\share\x\a", r"Z:\x"));
        // `.` and `..` by text on the real side (a missing file's form).
        assert!(covers(r"C:\x\.\y\..\a", r"C:\x\a"));
        // `..` stops at the drive's root and at the share, as Win32's does.
        assert_eq!(windows_key(r"C:\..\x"), windows_key(r"C:\x"));
        assert_eq!(
            windows_key(r"\\srv\share\..\x"),
            windows_key(r"\\srv\share\x")
        );
        // A `\\?\UNC\` entry is its share.
        assert!(covers(r"\\?\UNC\srv\share\x\a", r"\\?\UNC\srv\share\x"));
        // review #16712 F1: a name Win32 rewrites (a trailing dot or space)
        // has no key, so the order of the rewrite and `..` never grants.
        assert!(!covers(
            r"C:\proj\x\.. .\..\..\Windows\System32\f",
            r"C:\proj"
        ));
        // review #16719: three or more dots end in a dot too.
        for rewritten in [
            r"C:\proj\x.\a",
            r"C:\proj\x \a",
            r"C:\proj\...\a",
            r"C:\proj\x\...\..\a",
            r"\\srv.\share\a",
            r"\\..\x\y",
        ] {
            assert_eq!(
                windows_key(rewritten),
                Err(WindowsKeyError::Rewritten),
                "{rewritten}"
            );
        }
        // An inner dot is a name like any other.
        assert!(covers(r"C:\proj\x.y\a", r"C:\proj"));
        assert!(covers(r"C:\proj\.git\a", r"C:\proj"));
        // review #16712 F2: a DOS device name opens the device.
        for device in [
            r"C:\proj\NUL",
            r"C:\proj\con.txt",
            r"C:\proj\COM1",
            r"C:\proj\lpt9.log",
            r"C:\proj\AUX",
            r"C:\proj\prn",
            r"C:\proj\CONIN$",
            r"C:\proj\conout$",
            r"C:\proj\COM¹",
            r"C:\proj\NUL .txt",
            r"C:\proj\com0\a",
        ] {
            assert_eq!(
                windows_key(device),
                Err(WindowsKeyError::DevicePath),
                "{device}"
            );
            assert!(!covers(device, r"C:\proj"), "{device}");
        }
        for name in [r"C:\proj\console", r"C:\proj\com10", r"C:\proj\nully.txt"] {
            assert!(covers(name, r"C:\proj"), "{name}");
        }
        // Device paths and paths with no drive have no key.
        for device in [
            r"\\.\",
            r"\\.\PhysicalDrive0",
            r"//./PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\x",
            r"\\?\Volume{0}\x",
            r"\??\C:\x",
            r"\\?\UNC\?\x\y",
            r"\\?\UNC\.\pipe\x",
        ] {
            assert_eq!(
                windows_key(device),
                Err(WindowsKeyError::DevicePath),
                "{device}"
            );
            assert!(!covers(device, r"C:\"), "{device}");
        }
        for relative in ["C:foo", r"\foo", "foo", "C:", r"\\srv", r"\\srv\"] {
            assert_eq!(
                windows_key(relative),
                Err(WindowsKeyError::NotAbsolute),
                "{relative}"
            );
        }
        // A `:` in a share's server or share name has no key either.
        for stream in [r"\\srv:x\share\a", r"\\srv\share:s\a"] {
            assert_eq!(
                windows_key(stream),
                Err(WindowsKeyError::StreamName),
                "{stream}"
            );
        }
        // Off Windows the comparison stays exact (Sonnet review of 78a1ad48).
        assert!(!covers_on(Path::new("/x/A"), Path::new("/x/a"), false));
        assert!(covers_on(Path::new("/x/a/b"), Path::new("/x/a"), false));
        assert!(!covers_on(
            Path::new(r"\\?\C:\x\a"),
            Path::new(r"C:\x"),
            false
        ));
    }

    #[test]
    fn a_windows_allow_entry_names_the_place_windows_opens() {
        // 8, 10: refused (review #16388: `..` everywhere).
        for entry in [
            r"C:\a\..\b",
            r"C:\x.",
            // A trailing space of the whole entry is trimmed, as everywhere;
            // one inside the path is not.
            r"C:\x \y",
            r"C:\x.\y",
            "C:foo",
            r"\foo",
            r"\\.\PhysicalDrive0",
            r"C:\x\a.txt:s",
            r"~\a\..\b",
            r"~\x:s",
            "~/x.",
            r"~\x \y",
            r"C:\proj\NUL",
            r"~\proj\con.txt",
        ] {
            assert!(windows_allow_entry_error(entry).is_some(), "{entry}");
        }
        // `..` names its own reason (it also ends in a dot).
        for entry in [r"C:\a\..\b", r"~\a\..\b", "c:/a/../b"] {
            assert_eq!(
                windows_allow_entry_error(entry),
                Some("an allowed path must not contain `..`"),
                "{entry}"
            );
        }
        for entry in [
            r"C:\x",
            "c:/x",
            r"\\srv\share\x",
            r"\\?\C:\x",
            r"\\?\UNC\srv\share\x",
            "~",
            r"~\x",
            "~/x",
            r"C:\x\.\y",
        ] {
            assert_eq!(windows_allow_entry_error(entry), None, "{entry}");
        }
        // Broad: a drive or share root in any spelling, the home folder or
        // above it.
        let home = Path::new(r"C:\Users\Me");
        for entry in [
            r"C:\",
            "c:/",
            r"\\?\C:\",
            r"c:\users",
            r"C:\Users\me",
            r"\\srv\share",
            "~",
        ] {
            assert!(broad_allow_on(entry, Some(home), true), "{entry}");
        }
        for entry in [r"C:\Users\Me\proj", r"D:\Users", "C:foo"] {
            assert!(!broad_allow_on(entry, Some(home), true), "{entry}");
        }
        // review #16403: the spelling to copy when only non-ASCII case differs.
        assert_eq!(
            case_hint(r"\\?\C:\ÄBC", r"c:\äbc"),
            Some(r"C:\ÄBC".to_string())
        );
        assert_eq!(
            case_hint(r"\\?\UNC\srv\share\ÄBC", r"\\srv\share\äbc"),
            Some(r"\\srv\share\ÄBC".to_string())
        );
        assert_eq!(case_hint(r"\\?\C:\ABC", r"c:\abc"), None);
        assert_eq!(case_hint(r"\\?\C:\ÄBD", r"c:\äbc"), None);
        assert_eq!(case_hint(r"\\?\D:\ÄBC", r"c:\äbc"), None);
        // Only a path of the same length: a deeper real path is another place.
        assert_eq!(case_hint(r"\\?\C:\ÄBC\x", r"c:\äbc"), None);
    }

    /// The callers compare by the key on Windows: an allow, the admin's
    /// area, the wrapper's overlap and the specific-entry rule.
    #[cfg(windows)]
    #[test]
    fn the_windows_callers_compare_by_the_key() {
        let entries = vec!["c:/srv/open".to_string()];
        let real = Path::new(r"\\?\C:\SRV\Open\a.txt");
        assert!(!allows_covering(real, &entries, None, false).is_empty());
        assert!(within(real, &[r"C:\srv".to_string()]));
        assert!(entry_inside(r"c:/srv/open/x", r"C:\SRV\Open", None));
        assert!(allow_inside_block(
            Path::new(r"C:\srv\open\x"),
            r"c:/SRV/open",
            None
        ));
        assert!(broad_allow("c:/", None));
        assert!(allow_entry_error(r"C:\x.", false).is_some());
    }
}
