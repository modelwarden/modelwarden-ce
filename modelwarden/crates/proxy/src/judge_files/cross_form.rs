//! WSL cross-form folders (item 3; owner, 2026-10-14: "should work for
//! both"). A folder the client wrote in the other side's form is mapped to
//! this proxy host's native form, for the judge root and the display.
//!
//! Stage 1 is a pure text mapping:
//! - on a Windows proxy, `/mnt/<l>/…` becomes `<L>:\…`;
//! - on a Linux proxy inside WSL, `<L>:\…` becomes `/mnt/<l>/…`, and
//!   `\\wsl.localhost\<this distro>\…` (or `\\wsl$\…`) becomes `/…`.
//!
//! A WSL path that needs the distribution's name on Windows (`/home/…`) waits
//! for stage 2. WSL's default automount root `/mnt` is assumed; a custom
//! `wsl.conf` root is not followed.
//!
//! Anything outside the native syntax bar is rejected, never repaired:
//! control characters, an expansion (`$`, `%`, a leading `~`), `.` or `..`
//! segments, characters Windows forbids in a name, or a drive that is not
//! one ASCII letter.

#[cfg(not(windows))]
use std::path::{Component, Path, PathBuf};
use std::sync::OnceLock;

/// How this proxy host spells paths, for the mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PathHost {
    Windows,
    /// A Linux proxy inside WSL, with its distribution's name.
    Wsl {
        distro: String,
    },
    /// Any other host: nothing is mapped.
    Other,
}

/// This host's form, detected once at first use. A Linux host counts as WSL
/// exactly when `WSL_DISTRO_NAME` names a distribution (reviewer's review).
pub(crate) fn path_host() -> &'static PathHost {
    static HOST: OnceLock<PathHost> = OnceLock::new();
    HOST.get_or_init(|| {
        if cfg!(windows) {
            return PathHost::Windows;
        }
        match std::env::var("WSL_DISTRO_NAME") {
            Ok(distro) if !distro.trim().is_empty() => PathHost::Wsl {
                distro: distro.trim().to_string(),
            },
            _ => PathHost::Other,
        }
    })
}

/// The same byte bound as an identity path.
const MAX_MAPPED_BYTES: usize = mw_core::client_identity::PATH_CAP_BYTES;

/// The native form of `raw` on `host`, when `raw` is a folder written in the
/// other side's form. `None` for a native path, a path stage 1 cannot map,
/// and anything outside the syntax bar.
pub(crate) fn cross_form_native(raw: &str, host: &PathHost) -> Option<String> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() > MAX_MAPPED_BYTES || raw.chars().any(char::is_control) {
        return None;
    }
    match host {
        PathHost::Windows => {
            let tail = raw.strip_prefix("/mnt/")?;
            if has_expansion(tail) {
                return None;
            }
            let parts = segments(tail, &['/'])?;
            let (drive, rest) = parts.split_first()?;
            let drive = drive_letter(drive)?;
            // A backslash would split one POSIX name into two Windows ones.
            if rest
                .iter()
                .any(|part| part.contains(WINDOWS_FORBIDDEN) || part.contains('\\'))
            {
                return None;
            }
            Some(format!(
                "{}:\\{}",
                drive.to_ascii_uppercase(),
                rest.join("\\")
            ))
        }
        PathHost::Wsl { distro } => {
            if let Some(tail) = wsl_unc_tail(raw) {
                if has_expansion(tail) {
                    return None;
                }
                let parts = segments(tail, &['\\', '/'])?;
                let (named, rest) = parts.split_first()?;
                if !named.eq_ignore_ascii_case(distro) {
                    return None;
                }
                return Some(format!("/{}", rest.join("/")));
            }
            let bytes = raw.as_bytes();
            if bytes.len() < 3
                || !bytes[0].is_ascii_alphabetic()
                || bytes[1] != b':'
                || !matches!(bytes[2], b'\\' | b'/')
            {
                return None;
            }
            let tail = &raw[3..];
            if has_expansion(tail) {
                return None;
            }
            let parts = segments(tail, &['\\', '/'])?;
            let drive = char::from(bytes[0]).to_ascii_lowercase();
            Some(if parts.is_empty() {
                format!("/mnt/{drive}")
            } else {
                format!("/mnt/{drive}/{}", parts.join("/"))
            })
        }
        PathHost::Other => None,
    }
}

/// Characters a Windows file name cannot hold (besides separators).
const WINDOWS_FORBIDDEN: [char; 7] = [':', '*', '?', '"', '<', '>', '|'];

/// `$` and `%` expand in shells and Windows; a leading `~` is a home.
fn has_expansion(text: &str) -> bool {
    text.contains(['$', '%']) || text.starts_with('~')
}

/// The text after `\\wsl.localhost\` or `\\wsl$\` (either separator).
fn wsl_unc_tail(raw: &str) -> Option<&str> {
    let rest = raw
        .strip_prefix("\\\\")
        .or_else(|| raw.strip_prefix("//"))?;
    ["wsl.localhost", "wsl$"].into_iter().find_map(|server| {
        let head = rest.get(..server.len())?;
        let separator = rest.as_bytes().get(server.len())?;
        (head.eq_ignore_ascii_case(server) && matches!(separator, b'\\' | b'/'))
            .then(|| &rest[server.len() + 1..])
    })
}

/// The segments of `tail` split on `separators`; doubled separators are
/// dropped, and a `.` or `..` segment rejects the whole path.
fn segments<'a>(tail: &'a str, separators: &[char]) -> Option<Vec<&'a str>> {
    let mut parts = Vec::new();
    for part in tail.split(|c| separators.contains(&c)) {
        match part {
            "" => {}
            "." | ".." => return None,
            other => parts.push(other),
        }
    }
    Some(parts)
}

fn drive_letter(segment: &str) -> Option<char> {
    let mut chars = segment.chars();
    match (chars.next(), chars.next()) {
        (Some(letter), None) if letter.is_ascii_alphabetic() => Some(letter),
        _ => None,
    }
}

/// ModelWarden's own state in a mounted Windows home.
#[cfg(not(windows))]
const MOUNTED_HOME_PRIVATE: &[&str] = &["AppData/Roaming/modelwarden", "AppData/Local/modelwarden"];

#[cfg(not(windows))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MountedStore {
    Credential,
    ModelwardenState,
}

/// Whether `path` lies in a credential store, or in ModelWarden's own state,
/// of a Windows home mounted under `mount_root`. The path is normalized
/// lexically first, so `..` cannot step around the match.
#[cfg(not(windows))]
pub(crate) fn mounted_home_store(
    path: &Path,
    mount_root: &Path,
    home_secret_dirs: &[&str],
) -> Option<MountedStore> {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::ParentDir => {
                normalized.pop();
            }
            Component::CurDir => {}
            other => normalized.push(other.as_os_str()),
        }
    }
    let rest = normalized.strip_prefix(mount_root).ok()?;
    let parts: Vec<String> = rest
        .components()
        .map(|component| component.as_os_str().to_string_lossy().into_owned())
        .collect();
    let [drive, users, _user, tail @ ..] = parts.as_slice() else {
        return None;
    };
    if drive_letter(drive).is_none() || !users.eq_ignore_ascii_case("Users") {
        return None;
    }
    let under = |store: &&str| {
        let wanted: Vec<&str> = store.split('/').collect();
        tail.len() >= wanted.len()
            && wanted
                .iter()
                .zip(tail)
                .all(|(want, have)| have.eq_ignore_ascii_case(want))
    };
    if MOUNTED_HOME_PRIVATE.iter().any(under) {
        return Some(MountedStore::ModelwardenState);
    }
    // An NTFS 8.3 short name (`MICROS~1\CREDEN~1`) reaches a store under
    // another spelling, and canonicalize does not expand it on drvfs. Inside
    // a mounted home any alias-shaped component fails closed (reviewer's review).
    if tail.iter().any(|part| is_short_name_alias(part)) {
        return Some(MountedStore::Credential);
    }
    // One list in mw_core::credential_paths covers the home stores and the
    // mounted-Windows stores; the caller's list is the same source and is
    // chained for callers that pass a custom list in tests.
    mw_core::credential_paths::HOME_STORE_DIRS
        .iter()
        .chain(mw_core::credential_paths::JUDGE_ONLY_STORE_DIRS)
        .chain(home_secret_dirs)
        .any(under)
        .then_some(MountedStore::Credential)
}

/// One definition of an NTFS 8.3 alias, shared with the remote wrapper's
/// text-only checks (review #5506).
#[cfg(not(windows))]
use mw_wrapper::lexical::is_short_name_alias;

#[cfg(test)]
mod tests {
    use super::*;

    fn wsl() -> PathHost {
        PathHost::Wsl {
            distro: "Ubuntu".into(),
        }
    }

    #[test]
    fn a_windows_proxy_maps_mounted_drive_paths_only() {
        let host = PathHost::Windows;
        for (raw, mapped) in [
            ("/mnt/c/work/proj", Some("C:\\work\\proj")),
            ("/mnt/D/Users/x", Some("D:\\Users\\x")),
            ("/mnt/c", Some("C:\\")),
            ("/mnt/c//work///proj/", Some("C:\\work\\proj")),
            // Stage 2 or not mappable.
            ("/home/u/proj", None),
            ("/mnt", None),
            ("/mnt/cd/work", None),
            ("/mnt/1/work", None),
            // Rejected, never repaired.
            ("/mnt/c/work/../secret", None),
            ("/mnt/c/./work", None),
            ("/mnt/c/$HOME/x", None),
            ("/mnt/c/%USERPROFILE%/x", None),
            ("/mnt/c/a:b", None),
            ("/mnt/c/a\\b", None),
            ("/mnt/c/a\u{0}b", None),
            ("C:\\work", None),
        ] {
            assert_eq!(cross_form_native(raw, &host).as_deref(), mapped, "{raw}");
        }
    }

    #[test]
    fn a_wsl_proxy_maps_drive_paths_and_its_own_distribution() {
        let host = wsl();
        for (raw, mapped) in [
            ("C:\\work\\proj", Some("/mnt/c/work/proj")),
            ("d:/Users/x", Some("/mnt/d/Users/x")),
            ("C:\\", Some("/mnt/c")),
            (
                "\\\\wsl.localhost\\Ubuntu\\home\\u\\proj",
                Some("/home/u/proj"),
            ),
            ("\\\\WSL$\\ubuntu\\srv", Some("/srv")),
            ("//wsl.localhost/Ubuntu/home/u", Some("/home/u")),
            // Another distribution, or not mappable.
            ("\\\\wsl.localhost\\Debian\\home\\u", None),
            ("\\\\server\\share\\x", None),
            ("C:", None),
            ("C:work", None),
            ("/home/u/proj", None),
            // Rejected, never repaired.
            ("C:\\work\\..\\x", None),
            ("\\\\wsl.localhost\\Ubuntu\\home\\..\\root", None),
            ("C:\\%APPDATA%\\x", None),
            ("~\\x", None),
        ] {
            assert_eq!(cross_form_native(raw, &host).as_deref(), mapped, "{raw}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn the_short_name_alias_shape_is_exact() {
        for alias in [
            "MICROS~1",
            "credEN~2",
            "A~1",
            "GITHUB~12",
            "REPORT~2.TXT",
            "x~3.db",
        ] {
            assert!(is_short_name_alias(alias), "{alias}");
        }
        for name in [
            "notes~draft.md",
            "backup~",
            "~1",
            "toolong~1",
            "a~",
            "a~1.jpeg",
            ".ssh",
            "plain.txt",
            "a~b1",
        ] {
            assert!(!is_short_name_alias(name), "{name}");
        }
    }

    #[test]
    fn a_host_that_is_not_wsl_never_maps() {
        for raw in ["C:\\work", "/mnt/c/work", "\\\\wsl.localhost\\Ubuntu\\home"] {
            assert_eq!(cross_form_native(raw, &PathHost::Other), None, "{raw}");
        }
    }

    #[cfg(not(windows))]
    #[test]
    fn mounted_windows_credential_stores_and_state_are_matched_for_any_user() {
        let mount = Path::new("/mnt");
        let secret = [".docker", ".config/gcloud"];
        for (path, expected) in [
            (
                "/mnt/c/Users/alice/.ssh/id_ed25519",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/users/Bob/.docker/config.json",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/d/Users/x/AppData/Roaming/Microsoft/Credentials/x",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/appdata/local/microsoft/vault/y",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/AppData/Roaming/GitHub CLI/hosts.yml",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/.config/gcloud/creds.db",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/AppData/Roaming/modelwarden/config.json",
                Some(MountedStore::ModelwardenState),
            ),
            (
                "/mnt/c/Users/x/AppData/Local/ModelWarden/state.json",
                Some(MountedStore::ModelwardenState),
            ),
            // `..` cannot step around the match.
            (
                "/mnt/c/Users/x/proj/../.docker/config.json",
                Some(MountedStore::Credential),
            ),
            // 8.3 short names reach stores under another spelling: fail closed.
            (
                "/mnt/c/Users/x/AppData/Roaming/MODELW~1/config.json",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/AppData/Roaming/MICROS~1/CREDEN~1/x",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/AppData/Roaming/GITHUB~1/hosts.yml",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/APPDAT~1/Roaming/gh/hosts.yml",
                Some(MountedStore::Credential),
            ),
            (
                "/mnt/c/Users/x/proj/REPORT~2.TXT",
                Some(MountedStore::Credential),
            ),
            // A tilde outside the alias shape is an ordinary name.
            ("/mnt/c/Users/x/proj/notes~draft.md", None),
            ("/mnt/c/Users/x/proj/backup~", None),
            ("/mnt/c/Users/x/proj/toolongname~1", None),
            // Ordinary files, and paths outside a mounted home.
            ("/mnt/c/Users/x/proj/main.rs", None),
            ("/mnt/c/Users/x/.dockerfiles/a", None),
            ("/mnt/c/work/.docker/config.json", None),
            ("/home/u/.docker/config.json", None),
        ] {
            assert_eq!(
                mounted_home_store(Path::new(path), mount, &secret),
                expected,
                "{path}"
            );
        }
    }
}
