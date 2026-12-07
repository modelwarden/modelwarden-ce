//! The judge's path lists in the guard (review #16315, #16317; review #16323;
//! review #16319): the administrator's layer, then the user's, decided on one
//! path before the built-in protections. See `mw_core::judge_paths` for the
//! order and the matching rules.

use std::path::{Path, PathBuf};

use mw_core::config::{ClientOs, ModelWardenConfig, SelectedReadLists};
use mw_core::judge_paths::{self, AdminLayer, UserAllows};

/// The lists one guard applies.
#[derive(Debug, Clone)]
pub(crate) struct PathLists {
    pub(crate) admin: AdminLayer,
    /// The user's blocks for the call's client OS (`judge.read_lists`):
    /// the host section's always, plus a reported other OS's.
    pub(crate) user_blocked: Vec<String>,
    /// The selected OS's allows. Under a reported other OS they lift only
    /// that OS's blocks, never the host section's or a built-in (Reviewer
    /// #20281; see `user_source`).
    pub(crate) user_allowed: Vec<String>,
    /// Which section each user block came from (the refusal text), and how
    /// far the allows reach. `None` (fixtures) acts as the host's own OS.
    pub(crate) user_source: Option<SelectedReadLists>,
}

/// The lists' answer for one path.
pub(crate) enum ListVerdict {
    /// A block entry no allow lifts.
    Refused { by_admin: bool, entry: String },
    /// No block stands; `allows` are the effective allow entries covering the
    /// real file, as their matching forms, for the built-ins' naming rule.
    Passed { allows: Vec<PathBuf> },
}

impl PathLists {
    /// The lists for a call from `client` (owner #20126, review #20196): see
    /// `mw_core::config::read_lists`. The proxy host's OS gives exactly the
    /// former single lists.
    pub(crate) fn from_config(config: &ModelWardenConfig, client: ClientOs) -> Self {
        let selected = config.judge.read_lists_for(client);
        Self {
            // Unit tests never read this machine's admin file.
            #[cfg(not(test))]
            admin: judge_paths::admin_layer(),
            #[cfg(test)]
            admin: AdminLayer::Absent,
            user_blocked: selected.blocked.clone(),
            user_allowed: selected.allowed.clone(),
            user_source: Some(selected),
        }
    }

    /// The config key of the section a user block entry came from.
    pub(crate) fn user_block_source(&self, entry: &str) -> String {
        self.user_source
            .as_ref()
            .map(|source| source.block_source(entry))
            .unwrap_or_else(|| "judge.read_lists".into())
    }

    /// Decide `spelling` (absolute) whose real file is `real` (the lexical
    /// form when it is missing). A block matches any form of the path; an
    /// allow only the real file.
    pub(crate) fn decide(&self, spelling: &str, real: &Path, home: Option<&Path>) -> ListVerdict {
        let admin_allows = judge_paths::allows_covering(real, self.admin.allowed(), None, true);
        let user_allows = match self.admin.user_allows() {
            UserAllows::Never => Vec::new(),
            UserAllows::Within(within) if !judge_paths::within(real, within) => Vec::new(),
            UserAllows::Anywhere | UserAllows::Within(_) => {
                judge_paths::allows_covering(real, &self.user_allowed, home, false)
            }
        };
        // An admin block: only the admin's own allow lifts it.
        if let Some(entry) = standing_block(spelling, self.admin.blocked(), &admin_allows, None) {
            return ListVerdict::Refused {
                by_admin: true,
                entry,
            };
        }
        // A user block: only a user allow the admin permits lifts it; the user
        // can always add blocks, so an admin allow never does. Under a
        // reported other OS the host section's blocks come first and no user
        // allow lifts them (review #20281).
        let fixed = self
            .user_source
            .as_ref()
            .map_or(0, SelectedReadLists::fixed_blocks)
            .min(self.user_blocked.len());
        let (host_fixed, liftable) = self.user_blocked.split_at(fixed);
        let refused = standing_block(spelling, host_fixed, &[], home)
            .or_else(|| standing_block(spelling, liftable, &user_allows, home));
        if let Some(entry) = refused {
            return ListVerdict::Refused {
                by_admin: false,
                entry,
            };
        }
        // Only the host's own section may name a built-in protection.
        let user_allows = if self.allows_lift_builtins() {
            user_allows
        } else {
            Vec::new()
        };
        ListVerdict::Passed {
            allows: admin_allows.into_iter().chain(user_allows).collect(),
        }
    }

    /// Whether the user allows may lift a built-in protection by naming it:
    /// only on the host's own OS (review #20281).
    pub(crate) fn allows_lift_builtins(&self) -> bool {
        self.user_source
            .as_ref()
            .is_none_or(SelectedReadLists::allows_lift_builtins)
    }
}

/// The first block entry that matches `spelling` (any form) and that no
/// covering allow lifts. The more specific entry wins (review #16375, worker-1
/// #16381): an allow lifts a block only when the allow is the block's own
/// path or lies inside it, so a block written inside an allowed folder
/// keeps refusing, and the same path on both lists is read.
fn standing_block(
    spelling: &str,
    blocks: &[String],
    allows: &[PathBuf],
    home: Option<&Path>,
) -> Option<String> {
    blocks.iter().find_map(|block| {
        let entry = mw_wrapper::blocked_prefix_match(spelling, std::slice::from_ref(block))?;
        let lifted = allows
            .iter()
            .any(|allow| judge_paths::allow_inside_block(allow, block, home));
        (!lifted).then_some(entry)
    })
}

/// Whether `path` is this proxy's own process under `/proc`: `self`,
/// `thread-self`, its pid, or one of its threads' ids (a thread's folder is
/// reachable as `/proc/<tid>` although not listed). Its environment and memory
/// hold ModelWarden's own secrets, so no allow lifts it.
pub(crate) fn own_process_path(path: &Path) -> bool {
    let Ok(rest) = path.strip_prefix("/proc") else {
        return false;
    };
    let Some(first) = rest.components().next() else {
        return false;
    };
    let first = first.as_os_str().to_string_lossy();
    if first == "self" || first == "thread-self" {
        return true;
    }
    let Ok(id) = first.parse::<u32>() else {
        return false;
    };
    let pid = std::process::id();
    id == pid
        || std::fs::read_to_string(Path::new("/proc").join(&*first).join("status")).is_ok_and(
            |status| {
                status
                    .lines()
                    .find_map(|line| line.strip_prefix("Tgid:"))
                    .and_then(|tgid| tgid.trim().parse::<u32>().ok())
                    == Some(pid)
            },
        )
}

/// review #20477 item 5 (review #20498), the Windows control: on a Windows
/// proxy, a Linux or macOS claim's `/…` entries never reach the Windows
/// matcher, which reads such an entry as an unresolved root and would refuse
/// every file. The host's own block still refuses, and a malformed entry in
/// the host's own section still fails closed. Compiled by the MinGW check;
/// it runs on the Windows test VM.
#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use mw_core::config::{ClientOs, ModelWardenConfig};

    fn config() -> ModelWardenConfig {
        serde_json::from_value(serde_json::json!({
            "version": "judge-files-path-family",
            "judge": {"provider_chain": [], "share_file_contents": true},
            "wrapper_runtime": {"mode": "loopback"},
            "audit": {"log_dir": "C:\\nonexistent-mw-path-family-audit", "retention_days": 7}
        }))
        .unwrap()
    }

    fn passed(lists: &PathLists, path: &Path) -> bool {
        matches!(
            lists.decide(&path.display().to_string(), path, None),
            ListVerdict::Passed { .. }
        )
    }

    #[test]
    fn a_unix_claims_entries_never_refuse_a_local_windows_read() {
        let temp = tempfile::tempdir().expect("tempdir");
        let base = temp.path().join("mw-path-family-control");
        let open = base.join("open").join("a.txt");
        let vault = base.join("vault");
        let inside = vault.join("a.txt");
        for claimed in [ClientOs::Linux, ClientOs::Macos] {
            let mut config = config();
            config.judge.read_lists.windows.blocked_prefixes = vec![vault.display().to_string()];
            let section = config.judge.read_lists.get_mut(claimed);
            section.blocked_prefixes = vec!["/home/u/.secret".into(), "/Users/u/.secret".into()];
            section.allowed_prefixes = vec![inside.display().to_string()];
            let lists = PathLists::from_config(&config, claimed);
            assert!(passed(&lists, &open), "{claimed:?}");
            assert!(
                !passed(&lists, &inside),
                "{claimed:?}: the host's block stands"
            );

            // The same `/…` entry in the host's own section is malformed
            // here, and it still fails closed.
            config.judge.read_lists.windows.blocked_prefixes = vec!["/home/u/.secret".into()];
            let host_only = PathLists::from_config(&config, ClientOs::Windows);
            assert!(!passed(&host_only, &open), "{claimed:?}: fails closed");
        }
    }
}
