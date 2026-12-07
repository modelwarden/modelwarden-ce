//! The judge's path lists (review #16315, #16317; review #16323; review #16319):
//! rows for the order of checks, both layers, allow matching on the real file
//! and the naming rule for the built-ins. Every file is a fixture in a private
//! temp folder; the home folder is a fixture home, never the real one.
use serde_json::json;

use super::path_lists::PathLists;
use super::*;
use crate::wrapper_client::LoopbackWrapper;
use mw_core::command_facts::FactsCache;
use mw_core::judge_paths::{AdminLayer, AdminPathPolicy};

const MARKER: &str = "mw-path-lists-fixture";

fn config() -> ModelWardenConfig {
    serde_json::from_value(json!({
        "version": "judge-files-path-lists",
        "judge": {"provider_chain": [], "share_file_contents": true},
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/nonexistent-mw-path-lists-audit", "retention_days": 7}
    }))
    .unwrap()
}

fn call(command: &str) -> mw_core::types::ToolCall {
    mw_core::types::ToolCall {
        provider: "openai".into(),
        call_id: "call-path-lists".into(),
        name: "bash".into(),
        arguments: json!({ "command": command }),
        index: Some(0),
    }
}

/// `base/proj` is the root; `base/home` is a fixture home with an `.ssh`
/// store, a start-up file and notes; `base/data` holds plain files.
struct Tree {
    _dir: tempfile::TempDir,
    base: PathBuf,
    root: PathBuf,
    home: PathBuf,
}

impl Tree {
    fn new() -> Self {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let root = base.join("proj");
        let home = base.join("home");
        for file in [
            "home/.ssh/config",
            "home/.ssh/id_fixture",
            "home/notes/a.txt",
            "home/test.sh",
            "data/open/a.txt",
            "data/vault/a.txt",
            "data/both/a.txt",
            "proj/.env",
            "proj/readme.md",
        ] {
            let path = base.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, MARKER).unwrap();
        }
        Self {
            _dir: dir,
            base,
            root,
            home,
        }
    }

    fn at(&self, relative: &str) -> String {
        self.base.join(relative).display().to_string()
    }
}

/// A guard over the tree with the fixture home as `~` and its `.ssh` as a
/// home store, and the lists given.
fn guard<'a>(inner: &'a LoopbackWrapper, tree: &Tree, lists: PathLists) -> JudgeFileGuard<'a> {
    let mut guard = JudgeFileGuard::new(inner, Ok(tree.root.clone()), &config())
        .for_command(&call("true"), &FactsCache::new());
    guard.home = Some(tree.home.clone());
    guard.secret_dirs = vec![tree.home.join(".ssh")];
    guard.lists = lists;
    guard
}

fn user(blocked: &[String], allowed: &[String]) -> PathLists {
    PathLists {
        admin: AdminLayer::Absent,
        user_blocked: blocked.to_vec(),
        user_allowed: allowed.to_vec(),
        user_source: None,
    }
}

fn admin(policy: AdminPathPolicy, blocked: &[String], allowed: &[String]) -> PathLists {
    PathLists {
        admin: AdminLayer::Trusted(policy),
        user_blocked: blocked.to_vec(),
        user_allowed: allowed.to_vec(),
        user_source: None,
    }
}

async fn reads(guard: &JudgeFileGuard<'_>, path: &str) -> bool {
    guard
        .read_file(path)
        .await
        .is_ok_and(|read| read.content.contains(MARKER))
}

async fn refused(guard: &JudgeFileGuard<'_>, path: &str) -> String {
    let error = guard.read_file(path).await.unwrap_err().to_string();
    assert!(!error.contains(MARKER), "{path}: {error}");
    error
}

/// The owner's example: a path on both of the user's lists is read; a file
/// only on the block list is refused; an unlisted file reads.
#[tokio::test]
async fn a_path_on_both_user_lists_is_read() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let both = vec!["~/test.sh".to_string(), tree.at("data/both")];
    let blocked = [both.clone(), vec![tree.at("data/vault")]].concat();
    let guard = guard(&inner, &tree, user(&blocked, &both));
    assert!(reads(&guard, &tree.at("home/test.sh")).await);
    assert!(reads(&guard, &tree.at("data/both/a.txt")).await);
    assert!(
        refused(&guard, &tree.at("data/vault/a.txt"))
            .await
            .contains("judge.read_lists")
    );
    assert!(reads(&guard, &tree.at("data/open/a.txt")).await);
}

/// The more specific entry wins (review #16375, review #16381): a block
/// written inside an allowed folder keeps refusing, in both layers; an
/// allow inside a blocked folder reads; the same path on both lists reads
/// (the row above).
#[tokio::test]
async fn the_more_specific_entry_wins() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let (data, vault, open) = (tree.at("data"), tree.at("data/vault"), tree.at("data/open"));
    let nested_block = guard(
        &inner,
        &tree,
        user(std::slice::from_ref(&vault), std::slice::from_ref(&data)),
    );
    assert!(
        refused(&nested_block, &tree.at("data/vault/a.txt"))
            .await
            .contains("judge.read_lists")
    );
    assert!(reads(&nested_block, &tree.at("data/open/a.txt")).await);
    let nested_allow = guard(
        &inner,
        &tree,
        user(std::slice::from_ref(&data), std::slice::from_ref(&open)),
    );
    assert!(reads(&nested_allow, &tree.at("data/open/a.txt")).await);
    refused(&nested_allow, &tree.at("data/vault/a.txt")).await;
    let admin_nested = guard(
        &inner,
        &tree,
        admin(
            AdminPathPolicy {
                blocked_prefixes: vec![vault.clone()],
                allowed_prefixes: vec![data.clone()],
                ..Default::default()
            },
            &[],
            &[],
        ),
    );
    assert!(
        refused(&admin_nested, &tree.at("data/vault/a.txt"))
            .await
            .contains("administrator")
    );
    assert!(reads(&admin_nested, &tree.at("data/open/a.txt")).await);
    // The wrapper keeps a block a broader allow covers, and drops one an
    // allow lies inside (the guard decides that one per file).
    let wrapper = mw_core::judge_paths::wrapper_blocked_prefixes(
        &[],
        &["/srv/vault".to_string(), "/srv/both".to_string()],
        &["/srv".to_string(), "/srv/both/x".to_string()],
        &AdminLayer::Absent,
        None,
    );
    assert_eq!(wrapper, ["/srv/vault"]);
}

/// ModelWarden's own files are refused whatever the lists say, both layers
/// allowing them.
#[tokio::test]
async fn modelwardens_own_files_are_never_lifted() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let secret = tree.base.join("data/open/provider.key");
    std::fs::write(&secret, MARKER).unwrap();
    let everything = vec![tree.at("data"), "/proc".to_string()];
    let policy = AdminPathPolicy {
        allowed_prefixes: everything.clone(),
        allow_user_allowlist: true,
        ..Default::default()
    };
    let mut guard = guard(&inner, &tree, admin(policy, &[], &everything));
    guard.config_secret_files = vec![secret.clone()];
    assert!(
        refused(&guard, &secret.display().to_string())
            .await
            .contains("secret file named")
    );
    for own in [
        "/proc/self/environ",
        &format!("/proc/{}/status", std::process::id()),
    ] {
        assert!(
            refused(&guard, own)
                .await
                .contains("ModelWarden's own process"),
            "{own}"
        );
    }
}

/// The admin layer: its block refuses and its own allow lifts it; a user
/// allow never lifts it; an admin allow never lifts a user block; a user
/// allow is ignored with the switch off, and applies only inside
/// `user_allow_within` when that is set.
#[tokio::test]
async fn the_admin_layer_orders_the_lists() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let vault = tree.at("data/vault");
    let file = tree.at("data/vault/a.txt");
    let blocked_by_admin = AdminPathPolicy {
        blocked_prefixes: vec![vault.clone()],
        allow_user_allowlist: true,
        ..Default::default()
    };
    let g = guard(
        &inner,
        &tree,
        admin(blocked_by_admin.clone(), &[], std::slice::from_ref(&vault)),
    );
    assert!(refused(&g, &file).await.contains("administrator"));
    let lifted = AdminPathPolicy {
        allowed_prefixes: vec![vault.clone()],
        ..blocked_by_admin.clone()
    };
    let g = guard(&inner, &tree, admin(lifted.clone(), &[], &[]));
    assert!(reads(&g, &file).await);
    let g = guard(
        &inner,
        &tree,
        admin(lifted, std::slice::from_ref(&vault), &[]),
    );
    assert!(refused(&g, &file).await.contains("judge.read_lists"));
    let open = tree.at("data/open");
    let switch_off = AdminPathPolicy::default();
    let g = guard(
        &inner,
        &tree,
        admin(
            switch_off,
            std::slice::from_ref(&open),
            std::slice::from_ref(&open),
        ),
    );
    assert!(
        refused(&g, &tree.at("data/open/a.txt"))
            .await
            .contains("judge.read_lists")
    );
    let within = AdminPathPolicy {
        allow_user_allowlist: true,
        user_allow_within: vec![tree.at("data/both")],
        ..Default::default()
    };
    let lists = admin(
        within,
        &[open.clone(), tree.at("data/both")],
        &[open.clone(), tree.at("data/both")],
    );
    let g = guard(&inner, &tree, lists);
    assert!(reads(&g, &tree.at("data/both/a.txt")).await);
    assert!(
        refused(&g, &tree.at("data/open/a.txt"))
            .await
            .contains("judge.read_lists")
    );
}

/// An untrusted admin file keeps its blocks and turns user allows off.
#[tokio::test]
async fn an_untrusted_admin_file_turns_user_allows_off() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let open = tree.at("data/open");
    let lists = PathLists {
        admin: AdminLayer::Untrusted {
            blocked_prefixes: vec![tree.at("data/vault")],
            blocks_known: true,
            reason: "a folder above it can be written by others".into(),
        },
        user_blocked: vec![open.clone()],
        user_allowed: vec![open.clone()],
        user_source: None,
    };
    let g = guard(&inner, &tree, lists);
    assert!(
        refused(&g, &tree.at("data/vault/a.txt"))
            .await
            .contains("administrator")
    );
    assert!(
        refused(&g, &tree.at("data/open/a.txt"))
            .await
            .contains("judge.read_lists")
    );
}

/// An admin file that is there but can't be read or parsed: its blocks are
/// unknown, so nothing outside the agent's folder is shared, by any form, and
/// user allows are off; the folder itself still reads (Sonnet review of
/// 78a1ad48, finding 1).
#[tokio::test]
async fn an_unreadable_admin_file_shares_nothing_outside_the_root() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let open = tree.at("data/open");
    std::os::unix::fs::symlink(tree.base.join("data/open"), tree.root.join("open-link")).unwrap();
    let lists = PathLists {
        admin: AdminLayer::Untrusted {
            blocked_prefixes: Vec::new(),
            blocks_known: false,
            reason: "judge-paths.json can't be read: permission denied".into(),
        },
        user_blocked: Vec::new(),
        user_allowed: vec![open.clone()],
        user_source: None,
    };
    let g = guard(&inner, &tree, lists);
    for outside in [
        tree.at("data/open/a.txt"),
        tree.at("home/notes/a.txt"),
        format!("{}/../data/open/a.txt", tree.root.display()),
        tree.root.join("open-link/a.txt").display().to_string(),
    ] {
        let error = refused(&g, &outside).await;
        assert!(error.contains("judge-paths.json"), "{outside}: {error}");
    }
    assert!(reads(&g, &tree.at("proj/readme.md")).await);
}

/// An allow names a place, not where a link the agent can swap points: an
/// allowed folder replaced by the user's own link to the store, or to a
/// blocked folder, neither lifts the store nor the block (Sonnet review of
/// 78a1ad48, finding 2).
#[tokio::test]
async fn an_allow_entry_through_a_users_own_link_neither_moves_nor_lifts() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let to_store = tree.base.join("data/to-store");
    let to_vault = tree.base.join("data/to-vault");
    std::os::unix::fs::symlink(tree.home.join(".ssh"), &to_store).unwrap();
    std::os::unix::fs::symlink(tree.base.join("data/vault"), &to_vault).unwrap();
    let g = guard(
        &inner,
        &tree,
        user(
            &[tree.at("data/vault")],
            &[
                to_store.display().to_string(),
                to_vault.display().to_string(),
            ],
        ),
    );
    refused(&g, &tree.at("home/.ssh/id_fixture")).await;
    refused(&g, &to_store.join("id_fixture").display().to_string()).await;
    assert!(
        refused(&g, &tree.at("data/vault/a.txt"))
            .await
            .contains("judge.read_lists")
    );
    assert!(
        refused(&g, &to_vault.join("a.txt").display().to_string())
            .await
            .contains("judge.read_lists")
    );
}

/// The naming rule: an allow lifts a built-in only when it names the
/// protected path or something inside it; a parent like `~` never does.
#[tokio::test]
async fn an_allow_lifts_a_built_in_only_by_naming_it() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let ssh_config = tree.at("home/.ssh/config");
    let key = tree.at("home/.ssh/id_fixture");
    let env = tree.at("proj/.env");
    let g = guard(
        &inner,
        &tree,
        user(&[], &["~".to_string(), tree.at("proj")]),
    );
    for protected in [&ssh_config, &key, &env] {
        refused(&g, protected).await;
    }
    assert!(reads(&g, &tree.at("home/notes/a.txt")).await);
    let g = guard(
        &inner,
        &tree,
        user(&[], &["~/.ssh/config".to_string(), env.clone()]),
    );
    assert!(reads(&g, &ssh_config).await);
    assert!(reads(&g, &env).await);
    refused(&g, &key).await;
    let g = guard(&inner, &tree, user(&[], &["~/.ssh".to_string()]));
    assert!(reads(&g, &key).await);
}

/// An allow is decided on the real file: a link inside an allowed folder
/// that points into the store, and a climb out of an allowed folder, are not
/// allowed; a block matches every form, a link into a blocked folder too.
#[tokio::test]
async fn an_allow_matches_the_real_file_and_a_block_every_form() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let open = tree.base.join("data/open");
    std::os::unix::fs::symlink(tree.home.join(".ssh/id_fixture"), open.join("key-link")).unwrap();
    std::os::unix::fs::symlink(tree.base.join("data/vault"), open.join("vault-link")).unwrap();
    let g = guard(
        &inner,
        &tree,
        user(&[tree.at("data/vault")], &[open.display().to_string()]),
    );
    refused(&g, &open.join("key-link").display().to_string()).await;
    let climb = format!("{}/../vault/a.txt", open.display());
    assert!(refused(&g, &climb).await.contains("judge.read_lists"));
    let linked = open.join("vault-link/a.txt").display().to_string();
    assert!(refused(&g, &linked).await.contains("judge.read_lists"));
    assert!(reads(&g, &open.join("a.txt").display().to_string()).await);
}

/// A missing name under a block is refused as blocked, never answered as
/// missing, and never offered in read-ahead.
#[tokio::test]
async fn a_missing_name_under_a_block_is_blocked() {
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let g = guard(&inner, &tree, user(&[tree.at("data/vault")], &[]));
    let error = refused(&g, &tree.at("data/vault/later.txt")).await;
    assert!(error.contains("judge.read_lists"), "{error}");
    assert!(!error.contains("does not exist"), "{error}");
}

/// The wrapper's own list keeps every default with no allow inside it, and
/// leaves to the guard a listed block an allow overlaps.
#[test]
fn the_wrapper_list_keeps_its_defaults() {
    let defaults = vec!["~/.ssh".to_string(), "/proc/".to_string()];
    let home = Path::new("/home/fixture");
    let keep = mw_core::judge_paths::wrapper_blocked_prefixes(
        &defaults,
        &["/srv/vault".to_string(), "/srv/both".to_string()],
        &["/srv/both/x".to_string()],
        &AdminLayer::Absent,
        Some(home),
    );
    assert_eq!(keep, ["~/.ssh", "/proc/", "/srv/vault"]);
    let lifted = mw_core::judge_paths::wrapper_blocked_prefixes(
        &defaults,
        &[],
        &["~/.ssh/config".to_string(), "~".to_string()],
        &AdminLayer::Absent,
        Some(home),
    );
    assert_eq!(lifted, ["/proc/"]);
    // Only the user allows the admin layer lets act drop anything (Sonnet
    // review of 78a1ad48, finding 3): none when the switch is off, those
    // inside the area when it is scoped.
    let user_allows = ["~/.ssh/config".to_string(), "/srv/both/x".to_string()];
    let user_blocks = ["/srv/both".to_string()];
    let off = mw_core::judge_paths::wrapper_blocked_prefixes(
        &defaults,
        &user_blocks,
        &user_allows,
        &AdminLayer::Trusted(AdminPathPolicy::default()),
        Some(home),
    );
    assert_eq!(off, ["~/.ssh", "/proc/", "/srv/both"]);
    let scoped = mw_core::judge_paths::wrapper_blocked_prefixes(
        &defaults,
        &user_blocks,
        &user_allows,
        &AdminLayer::Trusted(AdminPathPolicy {
            allow_user_allowlist: true,
            user_allow_within: vec!["/srv".to_string()],
            ..AdminPathPolicy::default()
        }),
        Some(home),
    );
    assert_eq!(scoped, ["~/.ssh", "/proc/"]);
}

/// The other OS whose paths are of the host's kind (Linux and macOS share
/// the Unix family; this module runs on Unix only).
fn same_family_other() -> mw_core::config::ClientOs {
    use mw_core::config::ClientOs;
    ClientOs::ALL
        .into_iter()
        .find(|os| *os != ClientOs::host() && os.family() == ClientOs::host().family())
        .unwrap()
}

/// review #20196, #20281 (owner #20126): a call that claims another OS of the
/// host's path family keeps every block of the proxy host's section and adds
/// the claimed OS's blocks. The claimed OS's allows lift only its own
/// blocks: never a host block, never a built-in, even when they name one.
/// The host's allows are not selected. Each refusal names the section its
/// entry came from.
#[tokio::test]
async fn another_os_claim_keeps_the_host_blocks_and_its_allows_lift_only_its_own() {
    use mw_core::config::ClientOs;
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let other = same_family_other();
    let mut config = config();
    let host = config.judge.read_lists.host_mut();
    host.blocked_prefixes = vec![tree.at("data/vault"), tree.at("data/both")];
    host.allowed_prefixes = vec![tree.at("data/both")];
    let claimed_section = config.judge.read_lists.get_mut(other);
    claimed_section.blocked_prefixes = vec![tree.at("data/open")];
    claimed_section.allowed_prefixes = vec![
        // Lifts its own block for this one file.
        tree.at("data/open/a.txt"),
        // Names a host block and a built-in: neither is lifted.
        tree.at("data/vault"),
        "~/.ssh/config".to_string(),
    ];
    let host_key = format!(
        "judge.read_lists.{}.blocked_prefixes",
        ClientOs::host().as_str()
    );
    let other_key = format!("judge.read_lists.{}.blocked_prefixes", other.as_str());

    // The proxy host's own OS (also a missing or unknown field): exactly its
    // section, the allow lifting its block.
    let same = guard(
        &inner,
        &tree,
        PathLists::from_config(&config, ClientOs::host()),
    );
    assert!(reads(&same, &tree.at("data/both/a.txt")).await);
    assert!(reads(&same, &tree.at("data/open/a.txt")).await);
    assert!(
        refused(&same, &tree.at("data/vault/a.txt"))
            .await
            .contains(&host_key)
    );
    refused(&same, &tree.at("home/.ssh/config")).await;

    // Another OS claimed: the host's blocks stand (its own allow names one,
    // the host's allow is not selected), the claimed OS's block is added and
    // its allow lifts that block for the one file it names.
    let claimed = guard(&inner, &tree, PathLists::from_config(&config, other));
    assert!(
        refused(&claimed, &tree.at("data/vault/a.txt"))
            .await
            .contains(&host_key)
    );
    assert!(
        refused(&claimed, &tree.at("data/both/a.txt"))
            .await
            .contains(&host_key)
    );
    assert!(reads(&claimed, &tree.at("data/open/a.txt")).await);
    assert!(
        refused(&claimed, &tree.at("data/open/later.txt"))
            .await
            .contains(&other_key)
    );
    // A built-in stays refused although the claimed OS's allow names it.
    let built_in = refused(&claimed, &tree.at("home/.ssh/config")).await;
    assert!(!built_in.contains("judge.read_lists"), "{built_in}");
    assert!(reads(&claimed, &tree.at("proj/readme.md")).await);
}

/// The same claim builds the wrapper's own list: the built-in defaults and
/// the host section's blocks keep every user allow out; the claimed OS's
/// block is dropped (left to the guard) only where its own allow overlaps it.
#[test]
fn the_wrapper_list_under_another_os_keeps_defaults_and_host_blocks() {
    let other = same_family_other();
    let mut config = config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec!["/srv/vault".to_string()];
    let claimed_section = config.judge.read_lists.get_mut(other);
    claimed_section.blocked_prefixes = vec!["/srv/open".to_string(), "/srv/kept".to_string()];
    claimed_section.allowed_prefixes = vec![
        "/srv/open/a.txt".to_string(),
        "/srv/vault".to_string(),
        "~/.ssh/config".to_string(),
    ];
    for remote in [false, true] {
        let list = crate::response::wrapper_blocked_for(&config.judge, other, remote);
        for kept in ["/srv/vault", "/srv/kept"] {
            assert!(list.iter().any(|entry| entry == kept), "{kept}: {list:?}");
        }
        assert!(!list.iter().any(|entry| entry == "/srv/open"), "{list:?}");
        for default in mw_wrapper::default_blocked_prefixes() {
            assert!(list.contains(&default), "{default}: {list:?}");
        }
    }
}

/// review #20477 item 5 (review #20498): a claimed OS of the other path
/// family (Windows on this Unix proxy) never binds a read on this machine.
/// Its entries, a well-formed drive path and even this machine's spelling of
/// a real folder, refuse nothing here and its allows lift nothing. The
/// host's block stands. The loopback wrapper's list leaves them out; a
/// remote wrapper's list, matched as text with the client's paths, keeps
/// them. (The Windows twin, `/home/…` entries on a Windows proxy, is in
/// `path_lists::windows_tests`.)
#[tokio::test]
async fn a_claim_of_the_other_path_family_never_binds_a_read_on_this_machine() {
    use mw_core::config::ClientOs;
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let other = ClientOs::ALL
        .into_iter()
        .find(|os| os.family() != ClientOs::host().family())
        .unwrap();
    let mut config = config();
    config.judge.read_lists.host_mut().blocked_prefixes =
        vec![tree.at("data/vault"), tree.at("data/both")];
    let section = config.judge.read_lists.get_mut(other);
    let foreign = "C:\\Users\\fixture\\Vault".to_string();
    section.blocked_prefixes = vec![foreign.clone(), tree.at("data/open")];
    section.allowed_prefixes = vec![tree.at("data/vault/a.txt")];

    let claimed = guard(&inner, &tree, PathLists::from_config(&config, other));
    assert!(claimed.lists.user_allowed.is_empty());
    assert!(reads(&claimed, &tree.at("data/open/a.txt")).await);
    assert!(reads(&claimed, &tree.at("proj/readme.md")).await);
    let host_key = format!(
        "judge.read_lists.{}.blocked_prefixes",
        ClientOs::host().as_str()
    );
    // review #20535: never less than the host. Every host block refuses for
    // this claim exactly as for a call that reports the host's own OS.
    let same = guard(
        &inner,
        &tree,
        PathLists::from_config(&config, ClientOs::host()),
    );
    for file in ["data/vault/a.txt", "data/both/a.txt"] {
        assert!(
            refused(&claimed, &tree.at(file)).await.contains(&host_key),
            "{file}"
        );
        assert!(
            refused(&same, &tree.at(file)).await.contains(&host_key),
            "{file}"
        );
    }

    let loopback = crate::response::wrapper_blocked_for(&config.judge, other, false);
    let remote = crate::response::wrapper_blocked_for(&config.judge, other, true);
    for entry in [foreign, tree.at("data/open")] {
        assert!(!loopback.contains(&entry), "{entry}: {loopback:?}");
        assert!(remote.contains(&entry), "{entry}: {remote:?}");
    }
    for list in [&loopback, &remote] {
        for host_block in [tree.at("data/vault"), tree.at("data/both")] {
            assert!(list.contains(&host_block), "{host_block}: {list:?}");
        }
    }
}

/// The guard built for a call takes its lists from the call's OS: the same
/// claim through `with_client_os` refuses the host's block.
#[tokio::test]
async fn the_guard_takes_its_lists_from_the_calls_os() {
    use mw_core::config::ClientOs;
    let tree = Tree::new();
    let inner = LoopbackWrapper::default();
    let other = ClientOs::ALL
        .into_iter()
        .find(|os| *os != ClientOs::host())
        .unwrap();
    let mut config = config();
    config.judge.read_lists.host_mut().blocked_prefixes = vec![tree.at("data/vault")];
    config.judge.read_lists.host_mut().allowed_prefixes = vec![tree.at("data/vault/a.txt")];
    let mut built = JudgeFileGuard::new(&inner, Ok(tree.root.clone()), &config)
        .with_client_os(&config, other)
        .for_command(&call("true"), &FactsCache::new());
    built.home = Some(tree.home.clone());
    assert_eq!(built.client_os, other);
    assert!(built.lists.user_allowed.is_empty());
    assert!(
        refused(&built, &tree.at("data/vault/a.txt"))
            .await
            .contains("judge.read_lists.")
    );
}

/// Legacy single lists load into the proxy host's section: the same lists
/// as before for every call that reports the host's OS or nothing.
#[test]
fn legacy_lists_give_the_host_section() {
    use mw_core::config::ClientOs;
    let legacy: ModelWardenConfig = serde_json::from_value(json!({
        "version": "judge-files-path-lists",
        "judge": {
            "provider_chain": [],
            "blocked_prefixes": ["/srv/vault"],
            "allowed_prefixes": ["/srv/vault/open"]
        },
        "wrapper_runtime": {"mode": "loopback"},
        "audit": {"log_dir": "/nonexistent-mw-path-lists-audit", "retention_days": 7}
    }))
    .unwrap();
    let lists = PathLists::from_config(&legacy, ClientOs::host());
    assert_eq!(lists.user_blocked, ["/srv/vault"]);
    assert_eq!(lists.user_allowed, ["/srv/vault/open"]);
    assert_eq!(
        legacy.judge.read_lists.host().blocked_prefixes,
        ["/srv/vault"]
    );
    // Saved again: the per-OS form, and the blocks copied into the old field
    // for an older version, never the allows (review #21235, review #21237;
    // this reverses #20126's "never written").
    let saved = serde_json::to_value(&legacy.judge).unwrap();
    assert_eq!(saved["blocked_prefixes"], json!(["/srv/vault"]), "{saved}");
    assert_eq!(saved["allowed_prefixes"], json!([]), "{saved}");
    assert_eq!(
        saved["read_lists"][ClientOs::host().as_str()]["blocked_prefixes"],
        json!(["/srv/vault"])
    );
}
