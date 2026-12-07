//! Rows for the orphan-target disk check (review #16437). A file's ctime
//! can't be set backwards, so "old enough" is shown by passing a session
//! start and a clock after the fixture was made; "too new" by a session
//! start before it.

use super::*;
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "o1".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

#[test]
fn candidates_need_a_complete_delete_of_absolute_words() {
    assert_eq!(
        candidates(&bash("rm -r /srv/t/target /srv/x")).map(|paths| paths.len()),
        Some(2)
    );
    assert_eq!(
        candidates(&bash("/usr/bin/rm -r -- /srv/t/target && rmdir /srv/t"))
            .map(|paths| paths.len()),
        Some(2),
        "a system path to the program"
    );
    assert_eq!(candidates(&bash("rm -r target")), None, "relative");
    assert_eq!(
        candidates(&bash("rm -r ~/x")),
        None,
        "the proxy's HOME may not be the shell's"
    );
    assert_eq!(candidates(&bash("rm -r '/srv/t/target'")), None, "quoting");
    assert_eq!(candidates(&bash("rm -r /srv/t/{a,b}")), None, "braces");
    assert_eq!(candidates(&bash("rm -r \"$T\"")), None, "an expansion");
    assert_eq!(candidates(&bash("ls /srv/t")), None, "no delete");
    assert_eq!(candidates(&bash("rm -r /srv/t/target/..")), None, "a climb");
    assert_eq!(
        candidates(&bash("rm -r /srv/t/target/debug/l/../data")),
        None,
        "a climb after a possible link"
    );
    assert_eq!(
        candidates(&bash("rm -r /srv/t/./target")),
        None,
        "a dot part"
    );
    assert_eq!(
        candidates(&bash("rm -r /srv/t/target; rmdir /srv/t/empty")).map(|paths| paths.len()),
        Some(2),
        "deletes only"
    );
    for prefixed in [
        "mv /srv/t/target/debug /srv/t/target/d0; mv /srv/important /srv/t/target/debug; rm -r /srv/t/target/debug",
        "ln -s /srv/important /srv/t/target/debug/l && rm -r /srv/t/target",
        "touch /srv/t/target/CACHEDIR.TAG; rm -r /srv/t/target",
        "echo x > /srv/t/target/CACHEDIR.TAG; rm -r /srv/t/target",
        "cd /srv/t && rm -r /srv/t/target",
        "sudo rm -r /srv/t/target",
        "rm -r $(echo /srv/t/target)",
        "/var/tmp/x/rm -r /srv/t/target",
        "PATH=/var/tmp/x; rm -r /srv/t/target",
        "PATH=/var/tmp/x rm -r /srv/t/target",
        "HOME=/srv/important; rm -r ~/x",
        "rm() { :; }; rm -r /srv/t/target",
        "alias rm=ls; rm -r /srv/t/target",
        "rm -r /srv/t/target | cat",
        "rm -r /srv/t/target & rm -r /srv/x",
        "rm -r /srv/t/target > /srv/log",
        "rm -r /srv/t/target # note",
        "rm -r /srv/t/target || mv /srv/a /srv/b",
        // Review 2, L2: `rmdir -p` removes the parents too.
        "rmdir -p /srv/t/target/debug/empty",
        "rmdir -vp /srv/t/target/debug/empty",
        "/usr/bin/rmdir --parents /srv/t/target/debug/empty",
        // Review 3, L1: GNU takes a unique abbreviation (`--par` is
        // `--parents`), so only listed options pass.
        "rmdir --par /srv/t/target/debug/empty",
        "rmdir --p /srv/t/target/debug/empty",
        "rmdir -x /srv/t/target/debug/empty",
        "rmdir --verb /srv/t/target/debug/empty",
    ] {
        assert_eq!(candidates(&bash(prefixed)), None, "{prefixed}");
    }
    for listed in [
        "rmdir -v /srv/t/target/debug/empty",
        "rmdir --verbose /srv/t/target/debug/empty",
        "rmdir --ignore-fail-on-non-empty /srv/t/target/debug/empty",
        "rmdir -- /srv/t/target/debug/empty",
    ] {
        assert_eq!(
            candidates(&bash(listed)).map(|paths| paths.len()),
            Some(1),
            "a listed rmdir option: {listed}"
        );
    }
    let many: Vec<String> = (0..=64).map(|n| format!("/srv/t/target/f{n}")).collect();
    assert_eq!(
        candidates(&bash(&format!("rm {}", many.join(" ")))),
        None,
        "over the operand cap (review 2, L5)"
    );
    assert_eq!(
        candidates(&bash(&format!("rm {}", many[..64].join(" ")))).map(|paths| paths.len()),
        Some(64)
    );
}

#[test]
fn a_call_reported_from_another_machine_is_not_checked() {
    assert!(
        origin_is_here(None),
        "no host reported: this machine (G1's stated limit)"
    );
    assert!(origin_is_here(Some("  ")));
    assert!(!origin_is_here(Some("not-this-machine.example.test")));
    if let Ok(here) = std::fs::read_to_string("/proc/sys/kernel/hostname") {
        let here = here.trim();
        assert!(origin_is_here(Some(here)));
        assert!(origin_is_here(Some(&format!(
            "{}.example.test",
            here.to_ascii_uppercase()
        ))));
    }
}

#[cfg(target_os = "linux")]
mod disk {
    use super::super::imp::parse_locks;
    use super::*;
    use std::path::{Path, PathBuf};

    const SIGNATURE: &str =
        "Signature: 8a477f597d28d172789f06886806bc55\n# This file is a cache directory tag.\n";

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Old enough: a session start and clock two hours after the fixture.
    fn later() -> (u64, u64) {
        (now() + 7200, now() + 7200)
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        base: PathBuf,
    }

    impl Fixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let base = std::fs::canonicalize(dir.path()).unwrap();
            Self { _dir: dir, base }
        }

        /// A Cargo target at `base/name` whose one dep-info file records
        /// `roots` (absolute folders), under `profile` (`debug` or a
        /// triple's `x/debug`).
        fn target(&self, name: &str, profile: &str, roots: &[&Path]) -> PathBuf {
            let target = self.base.join(name);
            let deps = target.join(profile).join("deps");
            std::fs::create_dir_all(&deps).unwrap();
            std::fs::create_dir_all(target.join(profile).join(".fingerprint")).unwrap();
            std::fs::write(target.join("CACHEDIR.TAG"), SIGNATURE).unwrap();
            std::fs::write(target.join(".rustc_info.json"), "{}").unwrap();
            std::fs::write(target.join(profile).join(".cargo-lock"), "").unwrap();
            let mut text = String::from("/x/debug/deps/a.rmeta: src/lib.rs\n\nsrc/lib.rs:\n\n");
            for root in roots {
                text.push_str(&format!(
                    "# env-dep:CARGO_MANIFEST_DIR={}\n",
                    root.display()
                ));
            }
            std::fs::write(deps.join("a-0123.d"), text).unwrap();
            target
        }

        fn gone(&self) -> PathBuf {
            self.base.join("gone-worktree").join("modelwarden")
        }

        fn present(&self) -> PathBuf {
            let path = self.base.join("live-worktree");
            std::fs::create_dir_all(&path).unwrap();
            path
        }
    }

    fn lines(paths: &[PathBuf]) -> Vec<String> {
        let (first_seen, clock) = later();
        notes(paths, first_seen, clock)
    }

    #[test]
    fn an_orphan_target_gets_one_line_naming_it() {
        let fixture = Fixture::new();
        let target = fixture.target("wt-gone", "debug", &[&fixture.gone()]);
        let found = lines(std::slice::from_ref(&target));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].starts_with(&format!("{}: a Cargo build folder", target.display())));
        // review #16459: the line says the roots are a sample, and never more.
        assert!(found[0].contains(
            "(1 of 1 checked, from the crates that record one) are not present on this machine"
        ));
        for overclaim in ["orphan", "unused", "stale"] {
            assert!(!found[0].to_lowercase().contains(overclaim), "{overclaim}");
        }
        assert_eq!(
            lines(&[target.join("debug")]).len(),
            1,
            "a path inside it names the target"
        );
        let triple = fixture.target(
            "wt-triple",
            "x86_64-pc-windows-gnu/debug",
            &[&fixture.gone()],
        );
        assert_eq!(lines(&[triple]).len(), 1, "a triple's profile");
        let tools = fixture.target("wt-tools", "debug", &[&fixture.gone()]);
        std::fs::create_dir_all(tools.join("flycheck0")).unwrap();
        std::fs::write(tools.join("flycheck0/stdout"), "").unwrap();
        std::fs::create_dir_all(tools.join("llvm-cov-target/notes")).unwrap();
        assert_eq!(
            lines(&[tools]).len(),
            1,
            "rust-analyzer's and llvm-cov's folders (the latter triple-shaped)"
        );
    }

    #[test]
    fn a_live_or_unrecorded_source_gives_no_line() {
        let fixture = Fixture::new();
        let live = fixture.target("live", "debug", &[&fixture.present()]);
        assert!(lines(&[live]).is_empty(), "a recorded source exists");
        let mixed = fixture.target("mixed", "debug", &[&fixture.gone(), &fixture.present()]);
        assert!(lines(&[mixed]).is_empty(), "one gone, one live");
        let none = fixture.target("none", "debug", &[]);
        assert!(lines(&[none]).is_empty(), "no recorded source");
    }

    /// Review 3, M1: an absent recorded folder counts as removed here only
    /// when what remains of it is a real folder two or more parts deep on the
    /// target's device; the main fixture (its parent's parent remains) keeps
    /// its line.
    #[test]
    fn a_folder_that_was_never_on_this_machine_gives_no_line() {
        let fixture = Fixture::new();
        for (name, elsewhere) in [
            ("container", "/worker-orphan-no-such-top/workspace/crate"),
            ("shallow", "/usr/worker-orphan-no-such-folder/crate"),
            (
                "other-device",
                "/proc/sys/kernel/worker-orphan-no-such-folder",
            ),
        ] {
            let target = fixture.target(name, "debug", &[&fixture.gone(), Path::new(elsewhere)]);
            assert!(lines(&[target]).is_empty(), "{name}");
        }
        let both_here = fixture.target("here", "debug", &[&fixture.gone()]);
        assert_eq!(lines(&[both_here]).len(), 1, "the control");
    }

    /// review #16527 M1, the shapes: a container's top folder, another user's
    /// home and a system folder give no line (each may be refused by more
    /// than one condition; the next row tests them one at a time).
    #[test]
    fn a_folder_from_another_tree_gives_no_line() {
        let fixture = Fixture::new();
        for (name, elsewhere) in [
            ("workspace", "/workspace/worker-orphan-x"),
            ("other-home", "/home/worker-orphan-other-user/x"),
            ("system", "/usr/local/cargo/registry/src/worker-orphan-x"),
        ] {
            let target = fixture.target(name, "debug", &[&fixture.gone(), Path::new(elsewhere)]);
            assert!(lines(&[target]).is_empty(), "{name}");
        }
    }

    /// Review 4, MINOR 1: each condition on what is left of a recorded folder
    /// refuses alone, from a passing control: its device, its owner, its depth.
    #[test]
    fn each_condition_on_a_removed_folder_refuses_alone() {
        use std::os::unix::fs::MetadataExt;
        let fixture = Fixture::new();
        // The fixture's base exists; the recorded folder under it doesn't.
        let root = fixture.gone();
        let base = std::fs::metadata(&fixture.base).unwrap();
        let parts = fixture
            .base
            .components()
            .filter(|part| matches!(part, std::path::Component::Normal(_)))
            .count();
        let check = |device: u64, owner: u32, min_parts: usize| {
            super::super::imp::removed_here_with(&root, device, owner, min_parts).is_ok()
        };
        assert!(check(base.dev(), base.uid(), parts), "the control");
        assert!(!check(base.dev() ^ 1, base.uid(), parts), "another device");
        assert!(!check(base.dev(), base.uid() ^ 1, parts), "another owner");
        assert!(!check(base.dev(), base.uid(), parts + 1), "too shallow");
        // Review 5, MINOR 2: a link (or a file) where a folder was is not a
        // surviving folder, whatever its device, owner and depth: the source
        // may sit behind it.
        let link = fixture.base.join("link-to-nowhere");
        std::os::unix::fs::symlink(fixture.base.join("no-such-folder"), &link).unwrap();
        let file = fixture.base.join("plain-file");
        std::fs::write(&file, b"x").unwrap();
        for behind in [link.join("crate"), file.join("crate")] {
            let refused =
                super::super::imp::removed_here_with(&behind, base.dev(), base.uid(), parts);
            assert!(refused.is_err(), "{behind:?}");
        }
        // Review 5, MINOR 3: the depth the production check uses.
        assert_eq!(super::super::imp::MIN_SURVIVING_PARTS, 2);
    }

    /// review #16527 M1: the two orphans measured on the owner's machine (a
    /// removed worktree under a project folder that still exists), rebuilt.
    #[test]
    fn the_measured_orphan_shapes_give_the_line() {
        let fixture = Fixture::new();
        let project = fixture.base.join("projects").join("ModelWarden");
        std::fs::create_dir_all(&project).unwrap();
        for worktree in ["wt-sample-slice3", "wt-worker-receipt"] {
            let root = project
                .join(worktree)
                .join("modelwarden")
                .join("crates")
                .join("proxy");
            let target = fixture.target(worktree, "debug", &[&root]);
            assert_eq!(lines(&[target]).len(), 1, "{worktree}");
        }
    }

    /// review #16527 M2: a target changed after ModelWarden started gets no
    /// line, even for a session first seen later.
    #[test]
    fn a_target_changed_since_the_start_gives_no_line() {
        let fixture = Fixture::new();
        let target = fixture.target("since-start", "debug", &[&fixture.gone()]);
        let clock = now() + 7200;
        let bound = crate::session_files::SessionFiles::started_at(now().saturating_sub(10))
            .disk_check_bound("late-session", clock);
        assert!(
            notes(std::slice::from_ref(&target), bound, clock).is_empty(),
            "changed after the start"
        );
        let bound = crate::session_files::SessionFiles::started_at(now() + 3600)
            .disk_check_bound("late-session", clock);
        assert_eq!(notes(&[target], bound, clock).len(), 1, "the control");
    }

    /// review #16503 m1: a recorded folder with a `.` or `..` part refuses,
    /// so a live folder can't be spelled as one under the skipped Cargo home.
    #[test]
    fn a_recorded_folder_with_a_dot_part_gives_no_line() {
        let fixture = Fixture::new();
        let dotted = fixture.base.join("x").join("..").join("gone-worktree");
        let parent = fixture.target("parent", "debug", &[&fixture.gone(), &dotted]);
        assert!(lines(&[parent]).is_empty(), "a `..` part");
        let current = fixture.base.join(".").join("gone-worktree");
        let here = fixture.target("here", "debug", &[&fixture.gone(), &current]);
        assert!(lines(&[here]).is_empty(), "a `.` part");
        if let Some(home) = std::env::var_os("HOME") {
            let through_cargo_home = PathBuf::from(home)
                .join(".cargo")
                .join("..")
                .join("worker-orphan-fixture-not-a-folder");
            let spelled =
                fixture.target("spelled", "debug", &[&fixture.gone(), &through_cargo_home]);
            assert!(
                lines(&[spelled]).is_empty(),
                "a folder spelled through the Cargo home"
            );
        }
    }

    #[test]
    fn files_newer_than_the_session_give_no_line() {
        let fixture = Fixture::new();
        let target = fixture.target("fresh", "debug", &[&fixture.gone()]);
        let start = now().saturating_sub(10);
        assert!(
            notes(std::slice::from_ref(&target), start, now() + 7200).is_empty(),
            "written in this session"
        );
        assert!(
            notes(&[target], now() + 7200, now()).is_empty(),
            "under an hour old"
        );
    }

    /// Data moved into a target during the session changes the receiving
    /// folder's ctime, though the tag and dep-info files stay old.
    #[test]
    fn a_folder_changed_during_the_session_gives_no_line() {
        let fixture = Fixture::new();
        let target = fixture.target("moved-into", "debug", &[&fixture.gone()]);
        let outside = fixture.base.join("important");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("data.txt"), "mine").unwrap();
        let built = now();
        while now() <= built {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let session_start = built + 1;
        let clock = session_start + 7200;
        assert_eq!(
            notes(std::slice::from_ref(&target), session_start, clock).len(),
            1,
            "unchanged since before the session"
        );
        std::fs::rename(&outside, target.join("debug/important")).unwrap();
        assert!(
            notes(std::slice::from_ref(&target), session_start, clock).is_empty(),
            "a profile folder changed in the session"
        );
        let top = fixture.target("moved-top", "debug", &[&fixture.gone()]);
        let built = now();
        while now() <= built {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        assert_eq!(
            notes(std::slice::from_ref(&top), built + 1, built + 7201).len(),
            1
        );
        std::fs::create_dir(top.join("tmp")).unwrap();
        assert!(
            notes(&[top], built + 1, built + 7201).is_empty(),
            "the target folder changed in the session"
        );
    }

    /// Review 2, M1: data moved deep into a target, below the folders the
    /// target check reads, gives no line for anything that deletes it, while
    /// the target's untouched parts still get one.
    #[test]
    fn data_moved_anywhere_into_a_deleted_tree_gives_no_line() {
        let fixture = Fixture::new();
        let target = fixture.target("deep", "debug", &[&fixture.gone()]);
        std::fs::create_dir_all(target.join("doc/crate")).unwrap();
        std::fs::create_dir_all(target.join("debug/build/x-1/out")).unwrap();
        let outside = fixture.base.join("important");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("data.txt"), "mine").unwrap();
        let built = now();
        while now() <= built {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let (start, clock) = (built + 1, built + 7201);
        let check = |paths: &[PathBuf]| notes(paths, start, clock).len();
        for path in [target.join("doc"), target.join("debug"), target.clone()] {
            assert_eq!(
                check(std::slice::from_ref(&path)),
                1,
                "before: {}",
                path.display()
            );
        }
        std::fs::rename(&outside, target.join("doc/crate/important")).unwrap();
        std::fs::write(target.join("debug/build/x-1/out/new.txt"), "new").unwrap();
        for path in [
            target.join("doc/crate/important"),
            target.join("doc/crate"),
            target.join("doc"),
            target.join("debug/build"),
            target.join("debug"),
            target.clone(),
        ] {
            assert_eq!(
                check(std::slice::from_ref(&path)),
                0,
                "after: {}",
                path.display()
            );
        }
        assert_eq!(
            check(&[target.join("debug/deps")]),
            1,
            "an untouched part still qualifies"
        );
        assert_eq!(
            check(&[target.join("debug/deps"), target.join("doc")]),
            0,
            "every word must qualify"
        );
    }

    #[test]
    fn anything_but_cargos_own_shape_gives_no_line() {
        let fixture = Fixture::new();
        let stray = fixture.target("stray", "debug", &[&fixture.gone()]);
        std::fs::write(stray.join("notes.txt"), "mine").unwrap();
        assert!(lines(&[stray]).is_empty(), "a stray top-level file");

        let folder = fixture.target("folder", "debug", &[&fixture.gone()]);
        std::fs::create_dir(folder.join("photos")).unwrap();
        assert!(
            lines(&[folder]).is_empty(),
            "a top-level folder Cargo doesn't write"
        );

        let linked = fixture.target("linked", "debug", &[&fixture.gone()]);
        std::os::unix::fs::symlink(fixture.base.join("gone-worktree"), linked.join("release"))
            .unwrap();
        assert!(lines(&[linked]).is_empty(), "a link at the top");

        let top_only = fixture.base.join("top-only");
        std::fs::create_dir(&top_only).unwrap();
        std::fs::write(top_only.join("CACHEDIR.TAG"), SIGNATURE).unwrap();
        std::fs::write(
            top_only.join("x.d"),
            format!(
                "# env-dep:CARGO_MANIFEST_DIR={}\n",
                fixture.gone().display()
            ),
        )
        .unwrap();
        assert!(lines(&[top_only]).is_empty(), "dep-info only at the top");

        let untagged = fixture.target("untagged", "debug", &[&fixture.gone()]);
        std::fs::write(untagged.join("CACHEDIR.TAG"), "not a tag\n").unwrap();
        assert!(lines(&[untagged]).is_empty(), "a tag without the signature");

        let lookalike = fixture.base.join("target");
        std::fs::create_dir_all(lookalike.join("debug/deps")).unwrap();
        assert!(lines(&[lookalike]).is_empty(), "no tag at all");
    }

    #[test]
    fn every_operand_must_lie_inside_an_orphan_target() {
        let fixture = Fixture::new();
        let target = fixture.target("wt-gone", "debug", &[&fixture.gone()]);
        let other = fixture.base.join("other");
        std::fs::create_dir(&other).unwrap();
        assert!(lines(&[target.clone(), other]).is_empty(), "a mixed list");
        assert!(
            lines(std::slice::from_ref(&fixture.base)).is_empty(),
            "the parent of a target"
        );
        let link = fixture.base.join("via-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(lines(&[link]).is_empty(), "a word through a link");
        assert!(
            lines(&[target.join("missing")]).is_empty(),
            "a word that doesn't exist"
        );
    }

    #[test]
    fn a_held_build_lock_gives_no_line() {
        let fixture = Fixture::new();
        let target = fixture.target("building", "debug", &[&fixture.gone()]);
        let lock = std::fs::File::open(target.join("debug/.cargo-lock")).unwrap();
        // SAFETY: flock on an open file descriptor we own; released on drop.
        let rc = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&lock), libc::LOCK_EX) };
        assert_eq!(rc, 0);
        let inode = std::os::unix::fs::MetadataExt::ino(&lock.metadata().unwrap());
        let held = std::fs::read_to_string("/proc/locks").unwrap();
        assert!(
            parse_locks(&held).contains(&inode),
            "the lock shows in /proc/locks by inode"
        );
        assert!(
            lines(std::slice::from_ref(&target)).is_empty(),
            "a build holds it"
        );
        drop(lock);
        assert_eq!(lines(&[target]).len(), 1, "released, it qualifies");
    }

    #[test]
    fn proc_locks_lines_give_their_inodes() {
        let text = "1: FLOCK  ADVISORY  WRITE 4242 fd:01:131074 0 EOF\n\
                    2: POSIX  ADVISORY  READ 77 08:02:99 128 128\n\
                    2: -> POSIX  ADVISORY  WRITE 78 08:02:99 0 EOF\n";
        let found = parse_locks(text);
        assert!(found.contains(&131_074) && found.contains(&99) && found.len() == 2);
    }
}
