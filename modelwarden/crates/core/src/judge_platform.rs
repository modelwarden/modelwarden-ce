//! Platform file forms a judge read must refuse, or that make it local
//! (review #7820 items 1, 4-7 and 9; judge expanded evidence, slice 3).
//!
//! These are pure classifiers: they take a spelling, an attribute word or an
//! error and answer a question. Nothing here touches the file system, the
//! configuration or the judge. Slice 3 wires them into the judge's read scope;
//! until then the module only states the platform rules so they can be tested
//! on every host.
//!
//! The rules answer the platform questions a read scope needs: is this root a
//! plain fixed drive, does this component name an alternate stream or a
//! device, are these attributes a cloud placeholder, does this reparse tag
//! resolve through the final path, is this file hard-linked elsewhere, is the
//! root world-writable with a foreign owner, and is this error a refusal the
//! judge must never retry.

#[cfg(test)]
mod tests;

/// Why a canonical Windows path is not a plain drive-absolute read root.
///
/// The judge may read only `X:\…` and `\\?\X:\…` with `X` a drive letter.
/// Every other root form either reaches another machine, a device or a volume
/// before any check of ours runs, or is not absolute at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootFormRefusal {
    /// `\\?\UNC\server\share\…`: a network share under the extended prefix.
    Unc,
    /// `\\server\share\…`: a mapped or network share, which may send the
    /// user's credentials during the connection itself.
    MappedOrNetwork,
    /// `\\?\Volume{…}\…`: a volume GUID path, which ignores drive letters and
    /// may name a volume the user did not choose.
    Volume,
    /// `\\?\GLOBALROOT\…`: the object manager's global root, which reaches
    /// devices and shadow copies.
    GlobalRoot,
    /// `\\.\…`: the device namespace (`\\.\pipe\…`, `\\.\PhysicalDrive0`).
    DeviceNamespace,
    /// `\\wsl$\<distro>\…` or `\\wsl.localhost\<distro>\…`: a WSL share, a
    /// network round trip into another file system.
    Wsl,
    /// Anything that is not a drive-absolute path, such as `relative\path`,
    /// `C:relative` or a bare device name under `\\?\`.
    NotDriveAbsolute,
}

/// Classify a canonical Windows root spelling.
///
/// Accepts `\\?\X:\…` and `X:\…` where `X` is an ASCII letter, in either case,
/// with `/` accepted as a separator. Every other form is refused with the
/// reason, so the caller can log why the read was not attempted. The check is
/// textual on purpose: it runs before any file system call, and a
/// canonicalization would itself open the path.
pub fn windows_root_form(canonical: &str) -> Result<(), RootFormRefusal> {
    let normalized = canonical.replace('/', "\\");
    let lower = normalized.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("\\\\?\\") {
        return extended_root_form(rest);
    }
    if let Some(rest) = lower.strip_prefix("\\\\") {
        if is_share(rest, "wsl$") || is_share(rest, "wsl.localhost") {
            return Err(RootFormRefusal::Wsl);
        }
        if rest.starts_with(".\\") {
            return Err(RootFormRefusal::DeviceNamespace);
        }
        return Err(RootFormRefusal::MappedOrNetwork);
    }
    drive_absolute(&lower).ok_or(RootFormRefusal::NotDriveAbsolute)
}

/// The part of `windows_root_form` behind the `\\?\` prefix: the extended
/// prefix does not by itself make a path local, so the forms it can carry are
/// classified one by one.
fn extended_root_form(rest: &str) -> Result<(), RootFormRefusal> {
    if is_share(rest, "unc") {
        return Err(RootFormRefusal::Unc);
    }
    if rest.starts_with("volume{") {
        return Err(RootFormRefusal::Volume);
    }
    if is_share(rest, "globalroot") {
        return Err(RootFormRefusal::GlobalRoot);
    }
    drive_absolute(rest).ok_or(RootFormRefusal::NotDriveAbsolute)
}

/// Whether `rest` (already lowercased, no leading `\\`) starts with the share
/// name `name` as a whole component.
fn is_share(rest: &str, name: &str) -> bool {
    rest.strip_prefix(name)
        .is_some_and(|tail| tail.is_empty() || tail.starts_with('\\'))
}

/// `X:\…` with `X` an ASCII letter: exactly a drive letter, a colon and a
/// separator.
fn drive_absolute(text: &str) -> Option<()> {
    let bytes = text.as_bytes();
    if !bytes.first().is_some_and(u8::is_ascii_alphabetic) {
        return None;
    }
    if bytes.get(1) != Some(&b':') || bytes.get(2) != Some(&b'\\') {
        return None;
    }
    Some(())
}

/// Why one Windows path component (never the drive) cannot be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameRefusal {
    /// A `:` in the component names an alternate data stream (`x.txt:hidden`,
    /// or the `::$DATA` stream of the bare file).
    AlternateStream,
    /// A component ending in `.` or ` ` is trimmed by Win32 to a different
    /// name than the one listed, so the listed path is not the file it names.
    TrailingDotOrSpace,
    /// A DOS device name: opening it reaches a device, not a file in the
    /// directory, wherever the path points.
    DeviceName,
}

/// Classify one path component of a Windows path, excluding the drive.
///
/// The rules are Win32's own: any `:` is an alternate stream; a trailing `.`
/// or space is stripped by the name parser (except the `.` and `..`
/// components); and the stem before the first `.`, with trailing spaces
/// trimmed, is a device name when it is `CON`, `PRN`, `AUX`, `NUL`, `CONIN$`,
/// `CONOUT$`, `COM0`-`COM9`, `LPT0`-`LPT9`, or `COM`/`LPT` followed by one of
/// the superscript digits `¹` `²` `³`. Device names are refused with any
/// extension, so `nul.txt` and `Com1.log` are refused too.
pub fn windows_component_refusal(component: &str) -> Option<NameRefusal> {
    if component.contains(':') {
        return Some(NameRefusal::AlternateStream);
    }
    if component != "."
        && component != ".."
        && (component.ends_with('.') || component.ends_with(' '))
    {
        return Some(NameRefusal::TrailingDotOrSpace);
    }
    if is_device_name(component) {
        return Some(NameRefusal::DeviceName);
    }
    None
}

/// Win32 parses a device name from the stem before the first `.`, ignoring
/// trailing spaces, so `nul.txt` and `NUL ` both reach the device.
fn is_device_name(component: &str) -> bool {
    let stem = component.split('.').next().unwrap_or(component);
    let upper = stem.trim_end_matches(' ').to_ascii_uppercase();
    if matches!(
        upper.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) {
        return true;
    }
    numbered_device(&upper, "COM") || numbered_device(&upper, "LPT")
}

/// `COM0`-`COM9` and `LPT0`-`LPT9`, plus the superscript spellings Win32 also
/// accepts (`COM¹`, `LPT³`).
fn numbered_device(upper: &str, prefix: &str) -> bool {
    let Some(rest) = upper.strip_prefix(prefix) else {
        return false;
    };
    matches!(
        rest,
        "0" | "1"
            | "2"
            | "3"
            | "4"
            | "5"
            | "6"
            | "7"
            | "8"
            | "9"
            | "\u{00b9}"
            | "\u{00b2}"
            | "\u{00b3}"
    )
}

/// `FILE_ATTRIBUTE_OFFLINE`: the file's data is not available locally, so a
/// read would fetch or fail rather than return bytes already on the disk.
pub const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN`: opening the file starts a recall from the
/// cloud store.
pub const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
/// `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`: the first read of the file starts a
/// recall from the cloud store.
pub const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;
/// `SF_DATALESS` (Darwin `st_flags`): the file is a dataless placeholder whose
/// contents live only at the cloud provider.
pub const SF_DATALESS: u32 = 0x4000_0000;

/// Whether Windows attributes mark the file as a cloud placeholder, so a read
/// would trigger a network recall: any of `FILE_ATTRIBUTE_OFFLINE`,
/// `FILE_ATTRIBUTE_RECALL_ON_OPEN` or `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`.
pub fn windows_attributes_not_local(attributes: u32) -> bool {
    attributes
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        != 0
}

/// Whether Darwin's `st_flags` mark the file as a dataless placeholder
/// (`SF_DATALESS`), whose read would materialize it.
pub fn macos_flags_not_local(st_flags: u32) -> bool {
    st_flags & SF_DATALESS != 0
}

/// Whether a Windows reparse tag resolves to a final path, so the read
/// follows one local link to its target: `IO_REPARSE_TAG_SYMLINK`
/// (`0xA000_000C`), `IO_REPARSE_TAG_MOUNT_POINT` (`0xA000_0003`, a junction)
/// and the cloud placeholder tags whose low half is `IO_REPARSE_TAG_CLOUD`
/// (`0x9000_001A`). Any other tag is not a link the I/O manager follows, so it
/// is refused: dedup (`0x8000_0013`), WOF (`0x8000_0017`) and
/// `IO_REPARSE_TAG_APPEXECLINK` (`0x8000_001B`, an app execution alias). An
/// alias is not a link but a packaged-app launch target: a normal `CreateFile`
/// on it fails with `ERROR_CANT_ACCESS_FILE`, so there is no link for a final
/// path to resolve, and the read is refused like dedup and WOF.
pub fn windows_reparse_tag_resolved_by_final_path(tag: u32) -> bool {
    matches!(tag, 0xA000_000C | 0xA000_0003) || (tag & 0xFFFF_0FFF) == 0x9000_001A
}

/// Whether the file has any other hard link (`link_count > 1`), for an extra
/// root, where any shared file is refused.
///
/// The count says only that the file has at least one more link; it cannot say
/// whether that link is inside the read root or outside it, or where it is.
/// Extra roots refuse a shared file anyway, because a link to a protected file
/// cannot be seen by any path check: the protected path's own spelling never
/// appears in the path being read, so no root, deny list or prefix rule can
/// recognise the alias. Project roots keep the old behaviour instead; see
/// [`project_root_hard_link_refused`].
pub fn extra_root_hard_link_refused(link_count: u64) -> bool {
    link_count > 1
}

/// Whether a hard-linked file under a project root is refused.
///
/// Project roots keep today's hard-link behaviour: package and build trees
/// (pnpm stores, Cargo's `target/`) hard-link routinely, so a link count above
/// one is not by itself a reason to refuse a read there. Only a hard-linked
/// file whose basename is on the existing secret and sensitive name lists
/// ([`crate::credential_paths::sensitive_name`]) is refused. Extra roots use
/// [`extra_root_hard_link_refused`] instead: there any link count above one is
/// refused.
pub fn project_root_hard_link_refused(link_count: u64, file_name: &str) -> bool {
    link_count > 1 && crate::credential_paths::sensitive_name(file_name).is_some()
}

/// Whether a Unix mode has the world-writable bit (`0o002`).
pub fn world_writable_unix(mode: u32) -> bool {
    mode & 0o002 != 0
}

/// Whether a file in a world-writable root has an owner other than the proxy's
/// own user: anyone could have replaced it, so the judge refuses it. In a root
/// that is not world-writable the owner is not a reason to refuse.
pub fn foreign_owner_refused(in_world_writable_root: bool, file_uid: u32, proxy_uid: u32) -> bool {
    in_world_writable_root && file_uid != proxy_uid
}

/// How a judge file read failed, as far as the read scope cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadErrorClass {
    /// The operating system refused the open (`PermissionDenied`). On macOS
    /// the TCC prompt path reports `EPERM` here; the read is never retried and
    /// the judge never prompts.
    OsDenied,
    /// The file is not there.
    NotFound,
    /// Anything else, such as an I/O error or an unexpected kind.
    Other,
}

/// Classify a read error by [`std::io::Error::kind`] only.
///
/// Raw OS codes are deliberately not inspected: `1` and `13` mean different
/// things on Windows than `EPERM`/`EACCES` on Unix, and the kind is the
/// portable answer the std library already computed.
pub fn classify_read_error(error: &std::io::Error) -> ReadErrorClass {
    match error.kind() {
        std::io::ErrorKind::PermissionDenied => ReadErrorClass::OsDenied,
        std::io::ErrorKind::NotFound => ReadErrorClass::NotFound,
        _ => ReadErrorClass::Other,
    }
}

/// Credential locations to deny a judge read on macOS, as home- or
/// root-relative forward-slash patterns (#7820 item 8).
pub fn added_deny_entries_macos() -> &'static [&'static str] {
    &[
        "Library/Keychains",
        "Library/Cookies",
        "Library/Mail",
        "Library/Messages",
        "Library/Safari",
        "Library/Application Support/com.apple.TCC",
        "Library/Application Support/Google/Chrome",
        "Library/Application Support/Firefox/Profiles",
        "Library/Application Support/BraveSoftware",
        "Library/Application Support/Microsoft Edge",
        "Library/Application Support/Chromium",
        "Library/Application Support/Vivaldi",
        "Library/Application Support/com.operasoftware.Opera",
        "Library/Application Support/Arc",
        "/Library/Keychains",
        "/private/var/db",
    ]
}

/// Credential locations to deny a judge read on Windows, as home- or
/// root-relative forward-slash patterns (#7820 item 8).
pub fn added_deny_entries_windows() -> &'static [&'static str] {
    &[
        "AppData/Local/Google/Chrome/User Data",
        "AppData/Local/Microsoft/Edge/User Data",
        "AppData/Local/BraveSoftware/Brave-Browser/User Data",
        "AppData/Local/Chromium/User Data",
        "AppData/Local/Vivaldi/User Data",
        "AppData/Roaming/Opera Software/Opera Stable",
        "AppData/Roaming/Mozilla/Firefox/Profiles",
        "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
        // Arc on Windows lives under AppData/Local/Packages, which is already
        // listed here.
        "AppData/Local/Packages",
        "NTUSER.DAT",
        "C:/ProgramData/Microsoft/Crypto",
        "C:/Windows/System32/config",
    ]
}
