//! The judge's file-read lists per operating system (owner #20126; Reviewer
//! #20133, #20196; review #20201).
//!
//! `judge.read_lists` holds one block list and one allow list per OS
//! (`linux`, `windows`, `macos`); the OS of the machine the agent runs on
//! picks which apply. The legacy single lists `judge.blocked_prefixes` and
//! `judge.allowed_prefixes` are read as the proxy host OS's section (they
//! were matched with the host's rules) and are never written again.
//!
//! The client's OS is reported by the agent's plugin, so it is a claim, not a
//! fact. Reads on the proxy host therefore never get fewer blocks than the
//! host's own list:
//! - same OS (or nothing, or an unrecognised value, reported): that section,
//!   exactly as the single lists worked before;
//! - another OS of the host's path family reported (Linux and macOS share the
//!   Unix family): the host section's blocks plus that OS's blocks, and that
//!   OS's allows, which lift only that OS's own blocks: never a host block
//!   and never a built-in protection (review #20196, #20281);
//! - an OS of the other family reported (Windows on a Unix proxy, Linux or
//!   macOS on a Windows proxy): the host section's blocks for every read on
//!   this machine. That OS's entries name paths of another kind, so they are
//!   kept apart and compared only as text, with the client machine's paths
//!   (`SelectedReadLists::text_blocked`: the remote guard and the remote
//!   wrapper); its allows are not selected (review #20477 item 5, worker-1
//!   #20498).
//!
//! Reads on this machine keep the proxy host's compiled rules (`judge_paths`,
//! `mw_wrapper::blocked_prefix_match`), which refuse a host-section entry they
//! cannot resolve. An entry of the other family never reaches them: a
//! Windows matcher would read `/home/…` as an unresolved root and refuse
//! every file.

use serde::{Deserialize, Serialize};

/// The operating system a read list belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientOs {
    Linux,
    Windows,
    Macos,
}

impl ClientOs {
    pub const ALL: [ClientOs; 3] = [ClientOs::Linux, ClientOs::Windows, ClientOs::Macos];

    /// The OS this proxy runs on: where the legacy lists belong, and the
    /// selection when a client reports nothing usable.
    pub const fn host() -> Self {
        if cfg!(windows) {
            ClientOs::Windows
        } else if cfg!(target_os = "macos") {
            ClientOs::Macos
        } else {
            ClientOs::Linux
        }
    }

    /// A reported OS: the section names, or the platform names the plugins'
    /// runtimes give (`win32` from Node and Python, `darwin`). Anything else
    /// is not an OS and falls back to the host (never to "no list").
    pub fn from_reported(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "linux" => Some(ClientOs::Linux),
            "windows" | "win32" => Some(ClientOs::Windows),
            "macos" | "darwin" => Some(ClientOs::Macos),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            ClientOs::Linux => "linux",
            ClientOs::Windows => "windows",
            ClientOs::Macos => "macos",
        }
    }

    /// The path syntax this OS's section is written in.
    pub const fn family(self) -> PathFamily {
        match self {
            ClientOs::Windows => PathFamily::Windows,
            ClientOs::Linux | ClientOs::Macos => PathFamily::Unix,
        }
    }
}

/// The kind of path a section's entries name: `/…` paths for Linux and
/// macOS, drive and UNC paths for Windows (review #20477 item 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathFamily {
    Unix,
    Windows,
}

/// Where a call's client OS came from, for the audit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientOsSource {
    /// The client reported a recognised OS.
    Reported,
    /// Nothing, or an unrecognised value, was reported: the host's OS.
    Default,
}

impl ClientOsSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            ClientOsSource::Reported => "reported",
            ClientOsSource::Default => "default",
        }
    }
}

/// A call's client OS and where it came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientOsReport {
    pub os: ClientOs,
    pub source: ClientOsSource,
}

impl ClientOsReport {
    /// The proxy host's OS, for calls that carry no report (the proxy path,
    /// MCP, older plugins).
    pub const fn host_default() -> Self {
        Self {
            os: ClientOs::host(),
            source: ClientOsSource::Default,
        }
    }

    /// From a hook request's `client_os` value.
    pub fn from_reported(value: Option<&str>) -> Self {
        match value.and_then(ClientOs::from_reported) {
            Some(os) => Self {
                os,
                source: ClientOsSource::Reported,
            },
            None => Self::host_default(),
        }
    }
}

/// One OS's lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadList {
    /// Folders and files the judge never reads, on top of the built-in
    /// protections (review #16317: adds to them, never replaces them).
    #[serde(default)]
    pub blocked_prefixes: Vec<String>,
    /// Folders and files the judge may read even when a block entry covers
    /// them (review #16315, #16317). A built-in protection is lifted only by
    /// an entry that names it; ModelWarden's own files never are. An
    /// administrator's `judge-paths.json` decides whether these apply.
    #[serde(default)]
    pub allowed_prefixes: Vec<String>,
}

impl ReadList {
    pub fn is_empty(&self) -> bool {
        self.blocked_prefixes.is_empty() && self.allowed_prefixes.is_empty()
    }

    /// Adds `other`'s entries that are not already listed, in order.
    fn absorb(&mut self, blocked: &[String], allowed: &[String]) {
        for entry in blocked {
            if !self.blocked_prefixes.contains(entry) {
                self.blocked_prefixes.push(entry.clone());
            }
        }
        for entry in allowed {
            if !self.allowed_prefixes.contains(entry) {
                self.allowed_prefixes.push(entry.clone());
            }
        }
    }
}

/// `judge.read_lists`: one section per OS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadLists {
    #[serde(default)]
    pub linux: ReadList,
    #[serde(default)]
    pub windows: ReadList,
    #[serde(default)]
    pub macos: ReadList,
}

impl ReadLists {
    pub fn is_empty(&self) -> bool {
        ClientOs::ALL.iter().all(|os| self.get(*os).is_empty())
    }

    pub fn get(&self, os: ClientOs) -> &ReadList {
        match os {
            ClientOs::Linux => &self.linux,
            ClientOs::Windows => &self.windows,
            ClientOs::Macos => &self.macos,
        }
    }

    pub fn get_mut(&mut self, os: ClientOs) -> &mut ReadList {
        match os {
            ClientOs::Linux => &mut self.linux,
            ClientOs::Windows => &mut self.windows,
            ClientOs::Macos => &mut self.macos,
        }
    }

    /// The proxy host OS's section.
    pub fn host(&self) -> &ReadList {
        self.get(ClientOs::host())
    }

    /// The proxy host OS's section, to change.
    pub fn host_mut(&mut self) -> &mut ReadList {
        self.get_mut(ClientOs::host())
    }

    /// Moves the legacy single lists into the host OS's section (after its
    /// own entries, without duplicates).
    pub(crate) fn absorb_legacy(&mut self, blocked: &[String], allowed: &[String]) {
        self.host_mut().absorb(blocked, allowed);
    }

    /// The lists that apply to reads on this proxy host for a call from
    /// `client` (see the module documentation).
    pub fn select(&self, client: ClientOs) -> SelectedReadLists {
        self.select_on(ClientOs::host(), client)
    }

    /// [`Self::select`] on a proxy running on `host_os` (tests pick it).
    fn select_on(&self, host_os: ClientOs, client: ClientOs) -> SelectedReadLists {
        let host = self.get(host_os);
        let same = SelectedReadLists {
            client_os: client,
            host_os,
            blocked: host.blocked_prefixes.clone(),
            allowed: host.allowed_prefixes.clone(),
            other_family_blocked: Vec::new(),
            host_entries: host.blocked_prefixes.len(),
        };
        if client == host_os {
            return same;
        }
        let claimed = self.get(client);
        let fresh = |listed: &[String]| -> Vec<String> {
            claimed
                .blocked_prefixes
                .iter()
                .filter(|entry| !listed.contains(entry))
                .cloned()
                .collect()
        };
        if client.family() != host_os.family() {
            // review #20477 item 5: paths of another kind. They never reach
            // this machine's matcher; the text matcher compares them with
            // the client machine's paths. Its allows have nothing here to
            // lift.
            return SelectedReadLists {
                allowed: Vec::new(),
                other_family_blocked: fresh(&same.blocked),
                ..same
            };
        }
        let mut blocked = same.blocked.clone();
        blocked.extend(fresh(&same.blocked));
        SelectedReadLists {
            blocked,
            // review #20281: that OS's allows, which lift only its own blocks
            // (`fixed_blocks`, `allows_lift_builtins`).
            allowed: claimed.allowed_prefixes.clone(),
            ..same
        }
    }
}

/// The user's lists for one call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectedReadLists {
    pub client_os: ClientOs,
    pub host_os: ClientOs,
    /// The blocks for reads on this machine: the host section's, then (an OS
    /// of the host's path family reported) that OS's.
    pub blocked: Vec<String>,
    /// The selected OS's allows: the host section's when the client is on
    /// the host's OS, the reported OS's otherwise. Under another OS they lift
    /// only that OS's own blocks (`fixed_blocks`) and no built-in protection
    /// (`allows_lift_builtins`). Empty when the reported OS is of the other
    /// path family.
    pub allowed: Vec<String>,
    /// The reported OS's blocks when it is of the other path family: paths
    /// on the client's machine, never matched on this one (see
    /// [`Self::text_blocked`]).
    pub other_family_blocked: Vec<String>,
    host_entries: usize,
}

impl SelectedReadLists {
    /// The client reported the proxy host's OS (or nothing usable).
    pub fn same_os(&self) -> bool {
        self.client_os == self.host_os
    }

    /// How many leading `blocked` entries no user allow lifts: none on the
    /// host's own OS; the host section's under another OS (review #20281).
    pub fn fixed_blocks(&self) -> usize {
        if self.same_os() { 0 } else { self.host_entries }
    }

    /// Whether `allowed` may lift a built-in protection by naming it: only
    /// the host's own section may (review #20281).
    pub fn allows_lift_builtins(&self) -> bool {
        self.same_os()
    }

    /// The config key of the section a `blocked` entry came from, for the
    /// refusal text the judge reads.
    pub fn block_source(&self, entry: &str) -> String {
        let os = match self.blocked.iter().position(|listed| listed == entry) {
            Some(index) if index >= self.host_entries => self.client_os,
            Some(_) => self.host_os,
            None if self
                .other_family_blocked
                .iter()
                .any(|listed| listed == entry) =>
            {
                self.client_os
            }
            None => self.host_os,
        };
        format!("judge.read_lists.{}.blocked_prefixes", os.as_str())
    }

    /// Every selected block, for the text matcher that compares them with
    /// paths on the client's machine (the remote guard, the remote wrapper):
    /// `blocked`, then the other path family's entries.
    pub fn text_blocked(&self) -> Vec<String> {
        self.blocked
            .iter()
            .chain(&self.other_family_blocked)
            .cloned()
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(blocked: &[&str], allowed: &[&str]) -> ReadList {
        ReadList {
            blocked_prefixes: blocked.iter().map(|s| s.to_string()).collect(),
            allowed_prefixes: allowed.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn other_than_host() -> ClientOs {
        if ClientOs::host() == ClientOs::Windows {
            ClientOs::Linux
        } else {
            ClientOs::Windows
        }
    }

    #[test]
    fn reported_values_normalise_to_a_closed_set() {
        for (value, os) in [
            ("linux", ClientOs::Linux),
            (" Linux ", ClientOs::Linux),
            ("windows", ClientOs::Windows),
            ("win32", ClientOs::Windows),
            ("WIN32", ClientOs::Windows),
            ("macos", ClientOs::Macos),
            ("darwin", ClientOs::Macos),
        ] {
            assert_eq!(ClientOs::from_reported(value), Some(os), "{value}");
            let report = ClientOsReport::from_reported(Some(value));
            assert_eq!((report.os, report.source), (os, ClientOsSource::Reported));
        }
        for value in ["", "freebsd", "win", "android", "linux\u{0}", "none"] {
            assert_eq!(ClientOs::from_reported(value), None, "{value:?}");
            let report = ClientOsReport::from_reported(Some(value));
            assert_eq!(report, ClientOsReport::host_default(), "{value:?}");
        }
        assert_eq!(
            ClientOsReport::from_reported(None),
            ClientOsReport::host_default()
        );
        assert_eq!(ClientOsReport::host_default().source.as_str(), "default");
    }

    #[test]
    fn the_host_os_gets_its_own_section_exactly() {
        let mut lists = ReadLists::default();
        *lists.host_mut() = list(&["/srv/vault", "~/.secret"], &["/srv/vault/open"]);
        *lists.get_mut(other_than_host()) = list(&["C:\\Vault"], &["C:\\Open"]);
        let selected = lists.select(ClientOs::host());
        assert_eq!(selected.blocked, lists.host().blocked_prefixes);
        assert_eq!(selected.allowed, lists.host().allowed_prefixes);
    }

    fn key(os: ClientOs) -> String {
        format!("judge.read_lists.{}.blocked_prefixes", os.as_str())
    }

    #[test]
    fn each_os_has_its_path_family() {
        assert_eq!(ClientOs::Linux.family(), PathFamily::Unix);
        assert_eq!(ClientOs::Macos.family(), PathFamily::Unix);
        assert_eq!(ClientOs::Windows.family(), PathFamily::Windows);
    }

    #[test]
    fn another_os_of_the_hosts_family_adds_its_blocks_and_never_drops_the_hosts() {
        // review #20196, #20281: a client claiming another OS cannot turn the
        // host's blocks off; that OS's allows come along but may lift only
        // its own blocks and no built-in.
        for (host, claimed) in [
            (ClientOs::Linux, ClientOs::Macos),
            (ClientOs::Macos, ClientOs::Linux),
        ] {
            let mut lists = ReadLists::default();
            *lists.get_mut(host) = list(&["~/.ssh", "/srv/vault"], &["/srv/vault/open"]);
            *lists.get_mut(claimed) = list(&["/Users/x/Vault", "~/.ssh"], &["~/.ssh"]);
            let selected = lists.select_on(host, claimed);
            assert_eq!(
                selected.blocked,
                vec!["~/.ssh", "/srv/vault", "/Users/x/Vault"]
            );
            assert_eq!(selected.allowed, vec!["~/.ssh"]);
            assert!(selected.other_family_blocked.is_empty());
            assert_eq!(selected.text_blocked(), selected.blocked);
            assert_eq!(selected.fixed_blocks(), 2);
            assert!(!selected.same_os() && !selected.allows_lift_builtins());
            let same = lists.select_on(host, host);
            assert_eq!(
                (same.fixed_blocks(), same.allows_lift_builtins()),
                (0, true)
            );
            assert_eq!(selected.block_source("/srv/vault"), key(host));
            assert_eq!(selected.block_source("/Users/x/Vault"), key(claimed));
        }
        // An empty section for the claimed OS still leaves every host block.
        let mut host_only = ReadLists::default();
        *host_only.host_mut() = list(&["~/.ssh"], &[]);
        for claimed in ClientOs::ALL {
            assert_eq!(host_only.select(claimed).blocked.len(), 1, "{claimed:?}");
            assert_eq!(host_only.select(claimed).text_blocked().len(), 1);
        }
    }

    #[test]
    fn another_path_familys_entries_reach_only_the_text_matcher() {
        // review #20477 item 5: a Windows proxy's own reads never get a Linux
        // or macOS claim's `/…` entries (its matcher would refuse every file
        // for them), nor a Unix proxy's a Windows claim's. The text matcher
        // still compares them with the client machine's paths, and the
        // host's blocks always stand.
        for (host, claimed, foreign) in [
            (ClientOs::Windows, ClientOs::Linux, "/home/u/.secret"),
            (ClientOs::Windows, ClientOs::Macos, "/Users/u/.secret"),
            (ClientOs::Linux, ClientOs::Windows, "C:\\Users\\u\\Vault"),
            (ClientOs::Macos, ClientOs::Windows, "C:\\Users\\u\\Vault"),
        ] {
            let mut lists = ReadLists::default();
            *lists.get_mut(host) = list(&["~/.ssh"], &["~/open"]);
            *lists.get_mut(claimed) = list(&[foreign, "~/.ssh", "~/also"], &["~/also/one"]);
            let selected = lists.select_on(host, claimed);
            assert_eq!(selected.blocked, vec!["~/.ssh"], "{host:?} {claimed:?}");
            assert!(selected.allowed.is_empty());
            assert_eq!(selected.other_family_blocked, vec![foreign, "~/also"]);
            assert_eq!(selected.text_blocked(), vec!["~/.ssh", foreign, "~/also"]);
            assert_eq!(selected.fixed_blocks(), 1);
            assert!(!selected.same_os() && !selected.allows_lift_builtins());
            assert_eq!(selected.block_source(foreign), key(claimed));
            assert_eq!(selected.block_source("~/.ssh"), key(host));
        }
    }

    #[test]
    fn legacy_lists_join_the_host_section_without_duplicates() {
        let mut lists = ReadLists::default();
        *lists.host_mut() = list(&["/a"], &["/a/open"]);
        lists.absorb_legacy(
            &["/a".to_string(), "/b".to_string()],
            &["/a/open".to_string(), "/b/open".to_string()],
        );
        assert_eq!(lists.host().blocked_prefixes, vec!["/a", "/b"]);
        assert_eq!(lists.host().allowed_prefixes, vec!["/a/open", "/b/open"]);
    }

    #[test]
    fn sections_refuse_unknown_keys_and_are_written_in_full() {
        let typo = serde_json::json!({"linux": {"blocked_prefix": ["/a"]}});
        assert!(serde_json::from_value::<ReadLists>(typo).is_err());
        let unknown_os = serde_json::json!({"freebsd": {}});
        assert!(serde_json::from_value::<ReadLists>(unknown_os).is_err());
        // A missing section or list reads as empty.
        let partial = serde_json::json!({"windows": {"blocked_prefixes": ["C:\\Vault"]}});
        let lists: ReadLists = serde_json::from_value(partial).unwrap();
        assert_eq!(lists.windows.blocked_prefixes, vec!["C:\\Vault"]);
        assert!(lists.linux.is_empty() && lists.macos.is_empty());
        // Every section and list is written, so a settings row's pointer
        // (`/judge/read_lists/linux/blocked_prefixes`) always has its parent.
        let empty = serde_json::json!({"blocked_prefixes": [], "allowed_prefixes": []});
        assert_eq!(
            serde_json::to_value(&lists).unwrap(),
            serde_json::json!({
                "linux": empty,
                "windows": {"blocked_prefixes": ["C:\\Vault"], "allowed_prefixes": []},
                "macos": empty,
            })
        );
    }
}
