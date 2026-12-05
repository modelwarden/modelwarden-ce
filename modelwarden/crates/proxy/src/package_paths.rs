//! Filesystem predicates for authenticated incoming macOS package resources.
//!
//! This mode does not authenticate its own executable, interpret package
//! receipts, or retain authority over later Installer/shell operations. Those
//! boundaries remain with the authenticated package and privileged Installer.

use std::{io, str::FromStr};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackagePathPhase {
    Preinstall,
    Postinstall,
    Preremove,
    Postremove,
}

impl FromStr for PackagePathPhase {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "preinstall" => Ok(Self::Preinstall),
            "postinstall" => Ok(Self::Postinstall),
            "preremove" => Ok(Self::Preremove),
            "postremove" => Ok(Self::Postremove),
            _ => Err(
                "package-path-check requires preinstall, postinstall, preremove, or postremove"
                    .into(),
            ),
        }
    }
}

/// Check only the fixed root-volume package namespace, without mutations,
/// subprocesses, configuration/license loading, or caller-supplied paths.
pub fn check(phase: PackagePathPhase) -> io::Result<()> {
    #[cfg(target_os = "macos")]
    {
        // SAFETY: read-only process identity query; the caller cannot override it.
        if unsafe { libc::geteuid() } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "package-path-check requires effective root on macOS",
            ));
        }
        crate::background::check_package_paths(phase)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = phase;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "package-path-check is supported only on macOS",
        ))
    }
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum EntryKind {
    SharedRegular,
    PublicLink,
    PrivateAuthorization,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Presence {
    Optional,
    Required,
    Absent,
}

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct Entry {
    pub path: &'static str,
    pub kind: EntryKind,
    pub presence: Presence,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) const PUBLIC_LINK_TARGET: &str = "/usr/local/libexec/modelwarden/mw-proxy";

#[cfg(any(target_os = "macos", test))]
pub(crate) fn entries(phase: PackagePathPhase) -> [Entry; 6] {
    use EntryKind::{PrivateAuthorization, PublicLink, SharedRegular};
    use Presence::{Absent, Optional, Required};
    let payload = match phase {
        PackagePathPhase::Preinstall | PackagePathPhase::Preremove => Optional,
        PackagePathPhase::Postinstall => Required,
        PackagePathPhase::Postremove => Absent,
    };
    [
        Entry {
            path: PUBLIC_LINK_TARGET,
            kind: SharedRegular,
            presence: payload,
        },
        Entry {
            path: "/usr/local/bin/mw-proxy",
            kind: PublicLink,
            presence: payload,
        },
        Entry {
            path: "/usr/local/share/modelwarden/package-owner.plist",
            kind: SharedRegular,
            presence: if phase == PackagePathPhase::Preremove {
                Required
            } else {
                payload
            },
        },
        Entry {
            path: "/usr/local/share/modelwarden/ai.modelwarden.proxy.plist.template",
            kind: SharedRegular,
            presence: payload,
        },
        Entry {
            path: "/usr/local/share/modelwarden/rollback-designated-package.py",
            kind: SharedRegular,
            presence: payload,
        },
        Entry {
            path: "/private/var/run/ai.modelwarden.proxy.rollback.plist",
            kind: PrivateAuthorization,
            presence: if phase == PackagePathPhase::Preinstall {
                Optional
            } else {
                Absent
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_four_exact_phase_labels_are_valid() {
        for (label, phase) in [
            ("preinstall", PackagePathPhase::Preinstall),
            ("postinstall", PackagePathPhase::Postinstall),
            ("preremove", PackagePathPhase::Preremove),
            ("postremove", PackagePathPhase::Postremove),
        ] {
            assert_eq!(label.parse::<PackagePathPhase>().unwrap(), phase);
        }
        for invalid in [
            "",
            "Preinstall",
            "preinstall ",
            "--config",
            "/tmp",
            "remove",
        ] {
            assert!(invalid.parse::<PackagePathPhase>().is_err());
        }
    }

    #[test]
    fn fixed_phase_matrix_preserves_partial_removal_and_private_authorization() {
        assert!(
            entries(PackagePathPhase::Preinstall)
                .iter()
                .all(|e| e.presence == Presence::Optional)
        );
        let post = entries(PackagePathPhase::Postinstall);
        assert!(post[..5].iter().all(|e| e.presence == Presence::Required));
        assert_eq!(post[5].presence, Presence::Absent);
        let remove = entries(PackagePathPhase::Preremove);
        assert_eq!(remove[2].presence, Presence::Required);
        assert!(
            remove[..2]
                .iter()
                .chain(remove[3..5].iter())
                .all(|e| e.presence == Presence::Optional)
        );
        assert_eq!(remove[5].presence, Presence::Absent);
        assert!(
            entries(PackagePathPhase::Postremove)
                .iter()
                .all(|e| e.presence == Presence::Absent)
        );
        let paths: Vec<_> = post.iter().map(|entry| entry.path).collect();
        assert_eq!(
            paths.len(),
            paths.iter().collect::<std::collections::HashSet<_>>().len()
        );
        assert_eq!(
            post.iter()
                .filter(|e| e.kind == EntryKind::PublicLink)
                .count(),
            1
        );
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn real_public_checker_cannot_report_native_success_elsewhere() {
        assert_eq!(
            check(PackagePathPhase::Preinstall).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
