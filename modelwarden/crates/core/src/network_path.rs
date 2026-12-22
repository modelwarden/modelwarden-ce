//! Windows network-share and device paths, for every file read made on the
//! judge's behalf (Reviewer/Judge #3830).
//!
//! On Windows, opening `\\server\share\…` (or `//server/share/…`,
//! `\\?\UNC\server\share\…`, `\??\UNC\server\share\…`) makes the system
//! connect to that server, and it may send the user's credentials (an NTLM
//! exchange) before any check of ours runs. A `canonicalize`, `is_file` or
//! blocked-prefix match is enough. Device and object-namespace paths
//! (`\\.\…`, `\\?\GLOBALROOT\…`, `\??\pipe\…`, `\\?\Volume{…}\…`) reach
//! pipes, raw volumes and devices the same way.
//!
//! So a judge file read classifies the spelling first and refuses such a path
//! before any file-system call, unless the agent's own working directory is on
//! that same share: an agent working in a repository on a share is already
//! connected to it, and its own files stay readable.
//!
//! The classifier takes the platform as a parameter, so its Windows branch is
//! tested on every host. Off Windows nothing is a network path: `//x` is `/x`,
//! and `\\x` is a relative name.

use std::path::Path;

/// What a share or namespace spelling names on Windows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkTarget {
    /// `\\server\share\…` in any spelling. `steps` is true when a later
    /// segment could climb out of the share: `.`, `..`, or any segment of
    /// only dots and spaces (Win32 trims trailing dots and spaces).
    Share {
        server: String,
        share: String,
        steps: bool,
    },
    /// A device or object-namespace path, or a share spelling without a
    /// server.
    Device,
}

const fn is_separator(byte: u8) -> bool {
    matches!(byte, b'\\' | b'/')
}

/// The network or device target `text` names on Windows (`windows`), or
/// `None` for a local spelling: a drive path, the verbatim or NT drive form
/// (`\\?\C:\…`, `\??\C:\…`), a rooted or relative path.
///
/// Targets: every spelling that starts with two separators of either kind
/// (`\\h\s`, `//h/s`, `\\?\…`, `\\.\…`), and the NT object-manager prefix
/// `\??\`, which Win32 and the standard library pass through unchanged
/// (Reviewer, Reviewer and Reviewer, #4023–#4028). Either separator is accepted around
/// `??`; that only refuses more.
pub fn network_target(text: &str, windows: bool) -> Option<NetworkTarget> {
    if !windows {
        return None;
    }
    let bytes = text.as_bytes();
    if let [first, b'?', b'?', fourth, ..] = bytes
        && is_separator(*first)
        && is_separator(*fourth)
    {
        return namespaced(&text[4..], true);
    }
    if bytes.len() < 2 || !is_separator(bytes[0]) || !is_separator(bytes[1]) {
        return None;
    }
    let rest = &text[2..];
    match rest.as_bytes() {
        // `\\?\…` (verbatim): its drive form is local.
        [b'?', separator, ..] if is_separator(*separator) => namespaced(&rest[2..], true),
        // `\\.\…` (device namespace): every form is a device or a share.
        [b'.', separator, ..] if is_separator(*separator) => namespaced(&rest[2..], false),
        _ => Some(share(rest)),
    }
}

/// The part after a namespace prefix (`\\?\`, `\??\`, `\\.\`).
fn namespaced(after: &str, drive_is_local: bool) -> Option<NetworkTarget> {
    let bytes = after.as_bytes();
    if drive_is_local
        && let [letter, b':', tail @ ..] = bytes
        && letter.is_ascii_alphabetic()
        && tail.first().is_none_or(|byte| is_separator(*byte))
    {
        return None;
    }
    if after
        .as_bytes()
        .get(..3)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UNC"))
        && bytes.get(3).is_some_and(|&byte| is_separator(byte))
    {
        return Some(share(&after[4..]));
    }
    Some(NetworkTarget::Device)
}

/// `server\share\rest` (either separator) as a share target.
fn share(tail: &str) -> NetworkTarget {
    let mut parts = tail.split(['\\', '/']);
    let server = parts.next().unwrap_or_default();
    if server.is_empty() {
        return NetworkTarget::Device;
    }
    let share = parts.next().unwrap_or_default();
    let steps =
        parts.any(|part| !part.is_empty() && part.bytes().all(|b| matches!(b, b'.' | b' ')));
    NetworkTarget::Share {
        server: server.to_string(),
        share: share.to_string(),
        steps,
    }
}

/// Whether touching `text` could open a network share or device that the
/// agent's working directory `root` is not on. A share counts as the root's
/// own only when server and share match it (ignoring case), the share is
/// named, and no step segment follows. An unknown or local root admits no
/// share.
pub fn off_root(text: &str, root: Option<&Path>, windows: bool) -> bool {
    let Some(target) = network_target(text, windows) else {
        return false;
    };
    let NetworkTarget::Share {
        server,
        share,
        steps,
    } = target
    else {
        return true;
    };
    let root_share = root
        .and_then(Path::to_str)
        .and_then(|root| network_target(root, windows));
    let Some(NetworkTarget::Share {
        server: root_server,
        share: root_share,
        ..
    }) = root_share
    else {
        return true;
    };
    let same = !share.is_empty()
        && server.eq_ignore_ascii_case(&root_server)
        && share.eq_ignore_ascii_case(&root_share);
    !same || steps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(server: &str, share: &str) -> Option<NetworkTarget> {
        Some(NetworkTarget::Share {
            server: server.into(),
            share: share.into(),
            steps: false,
        })
    }

    #[test]
    fn every_share_and_namespace_spelling_is_a_target_on_windows() {
        let host = "host.example.test";
        for (text, expected) in [
            (r"\\host.example.test\x\y.sh", target(host, "x")),
            ("//host.example.test/x/y.sh", target(host, "x")),
            (r"\/host.example.test/x", target(host, "x")),
            (r"/\host.example.test\x", target(host, "x")),
            (r"\\?\UNC\host.example.test\x\y", target(host, "x")),
            (r"\\?\unc/host.example.test/x", target(host, "x")),
            (r"\\.\UNC\host.example.test\x", target(host, "x")),
            (r"\??\UNC\host.example.test\x\y", target(host, "x")),
            (r"\??\unc\host.example.test\x", target(host, "x")),
            ("/??/UNC/host.example.test/x", target(host, "x")),
            (r"\??/UNC\host.example.test\x", target(host, "x")),
            (
                r"\\host.example.test@SSL\DavWWWRoot\x",
                target("host.example.test@SSL", "DavWWWRoot"),
            ),
            (r"\\host.example.test", target(host, "")),
            (r"\\.\pipe\name", Some(NetworkTarget::Device)),
            (r"\\.\C:\x", Some(NetworkTarget::Device)),
            (r"\\.\PhysicalDrive0", Some(NetworkTarget::Device)),
            (r"\\?\GLOBALROOT\Device\x", Some(NetworkTarget::Device)),
            (r"\\?\Volume{0}\x", Some(NetworkTarget::Device)),
            (r"\??\GLOBALROOT\Device\x", Some(NetworkTarget::Device)),
            (r"\??\pipe\x", Some(NetworkTarget::Device)),
            (r"\??\Volume{0}\x", Some(NetworkTarget::Device)),
            (r"\\?\c:x", Some(NetworkTarget::Device)),
            (r"\\?\UNC", Some(NetworkTarget::Device)),
            (r"\\\x\y", Some(NetworkTarget::Device)),
            (r"\\", Some(NetworkTarget::Device)),
        ] {
            assert_eq!(network_target(text, true), expected, "{text}");
        }
    }

    #[test]
    fn local_spellings_are_no_target_on_windows() {
        for text in [
            r"\\?\C:\Users\x\repo\run.sh",
            r"\\?\c:/x",
            r"\\?\D:",
            r"\??\C:\x",
            r"\??\d:",
            r"C:\Users\x\run.sh",
            "C:/Users/x/run.sh",
            r"\Users\x",
            "/Users/x",
            r"\??",
            r"\??x\y",
            "relative/run.sh",
            r"relative\run.sh",
            "",
            r"\",
        ] {
            assert_eq!(network_target(text, true), None, "{text}");
        }
    }

    #[test]
    fn nothing_is_a_network_path_off_windows() {
        for text in [
            r"\\host.example.test\x\y.sh",
            "//host.example.test/x/y.sh",
            r"\\?\UNC\host.example.test\x",
            r"\??\UNC\host.example.test\x",
            r"\\.\pipe\name",
        ] {
            assert_eq!(network_target(text, false), None, "{text}");
            assert!(!off_root(text, None, false), "{text}");
        }
    }

    #[test]
    fn dot_and_space_segments_after_the_share_are_steps() {
        for text in [
            r"\\host.example.test\x\..\y\z",
            r"\\host.example.test\x\.\y",
            r"\\host.example.test\x\.. \y",
            r"\\host.example.test\x\.. .\y",
            r"\\host.example.test\x\...\y",
        ] {
            assert!(
                matches!(
                    network_target(text, true),
                    Some(NetworkTarget::Share { steps: true, .. })
                ),
                "{text}"
            );
        }
        assert_eq!(
            network_target(r"\\host.example.test\x\a.b\.hidden", true),
            target("host.example.test", "x")
        );
    }

    #[test]
    fn only_the_roots_own_share_is_admitted() {
        let root = Path::new(r"\\?\UNC\files.example.test\Repos\project");
        for admitted in [
            r"\\files.example.test\Repos\project\run.sh",
            r"\\FILES.example.test\repos\other\x.sh",
            "//files.example.test/Repos/project/run.sh",
            r"\\?\UNC\files.example.test\Repos\project\run.sh",
            r"\??\UNC\files.example.test\Repos\project\run.sh",
            r"C:\Users\x\run.sh",
            "relative.sh",
        ] {
            assert!(!off_root(admitted, Some(root), true), "{admitted}");
        }
        for refused in [
            r"\\host.example.test\Repos\project\run.sh",
            r"\\files.example.test\Other\run.sh",
            r"\\files.example.test\Repos\..\Other\run.sh",
            r"\\files.example.test\Repos\.. \Other\run.sh",
            r"\\files.example.test\Repos\.\x",
            r"\\files.example.test",
            r"\\files.example.test\\Repos\x",
            r"\\files.example.test@SSL\Repos\x",
            r"\\.\pipe\name",
            r"\??\pipe\name",
            r"\\.\UNC\files.example.test\Repos\..\x",
        ] {
            assert!(off_root(refused, Some(root), true), "{refused}");
        }
    }

    #[test]
    fn a_local_or_unknown_root_admits_no_share() {
        for root in [Some(Path::new(r"\\?\C:\Users\x\repo")), None] {
            assert!(off_root(r"\\host.example.test\x\y.sh", root, true));
            assert!(off_root("//host.example.test/x/y.sh", root, true));
            assert!(off_root(r"\??\UNC\host.example.test\x\y.sh", root, true));
            assert!(!off_root(r"\\?\C:\Users\x\repo\y.sh", root, true));
        }
    }

    /// The classifier agrees with the standard library's own prefix parse
    /// for every spelling the standard library recognises (W3 probe row).
    /// `std::path::Prefix` has no NT variant: `\??\UNC\h\s` parses as a root
    /// directory followed by `??`, so its rows are expected separately.
    #[cfg(windows)]
    #[test]
    fn the_classifier_agrees_with_std_path_prefixes() {
        use std::path::{Component, Prefix};
        for text in [
            r"\\host.example.test\x\y",
            r"\\?\UNC\host.example.test\x\y",
            r"\\?\C:\x",
            r"\\.\pipe\name",
            r"\\?\GLOBALROOT\x",
            r"C:\x",
        ] {
            let Some(Component::Prefix(prefix)) = Path::new(text).components().next() else {
                panic!("{text}: no prefix");
            };
            let expected = match prefix.kind() {
                Prefix::UNC(server, share) | Prefix::VerbatimUNC(server, share) => {
                    Some(NetworkTarget::Share {
                        server: server.to_string_lossy().into_owned(),
                        share: share.to_string_lossy().into_owned(),
                        steps: false,
                    })
                }
                Prefix::Disk(_) | Prefix::VerbatimDisk(_) => None,
                Prefix::DeviceNS(_) | Prefix::Verbatim(_) => Some(NetworkTarget::Device),
            };
            assert_eq!(network_target(text, true), expected, "{text}");
        }
        for (text, expected) in [
            (
                r"\??\UNC\host.example.test\x\y",
                target("host.example.test", "x"),
            ),
            (r"\??\GLOBALROOT\x", Some(NetworkTarget::Device)),
            (r"\??\C:\x", None),
        ] {
            assert!(
                !matches!(
                    Path::new(text).components().next(),
                    Some(Component::Prefix(_))
                ),
                "{text}: std now parses an NT prefix; extend the agreement table"
            );
            assert_eq!(network_target(text, true), expected, "{text}");
        }
    }

    #[test]
    fn multibyte_utf8_after_namespace_prefix_never_panics() {
        for text in [
            r"\\?\éx",
            r"\\?\éa\b",
            r"\??\漢字",
            r"\\.\😀\pipe",
            r"\\?\ü\n\c",
            r"\\?\éUNC\host.example.test\share",
        ] {
            assert_eq!(
                network_target(text, true),
                Some(NetworkTarget::Device),
                "{text}"
            );
        }
    }
}
