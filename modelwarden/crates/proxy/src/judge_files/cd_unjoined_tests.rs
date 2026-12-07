//! U28 W1 (b) (review #16226, review #16227): the per-name decision of a proxy
//! that does not join a `cd` folder (Windows, until W2). Compiled on every
//! platform, so the decision the Windows arm takes is tested here.

use mw_core::command_facts::{Dialect, analyze};

use super::cd_base::CdBases;

fn refuses(command: &str, name: &str, tool: bool, root: &std::path::Path) -> bool {
    CdBases::from_facts(&analyze(Dialect::PosixShell, command)).refuses_unjoined(name, tool, root)
}

#[test]
fn a_name_run_in_another_folder_is_refused() {
    let root = tempfile::tempdir().unwrap();
    for command in [
        "cd /fixture/x && cat f",
        "cd /fixture/x; cat f",
        "cd /fixture/x\ncat f",
        "cd ./sub && cat f",
        "cd /fixture/x; touch g; cat f",
        // W1 (a): PowerShell's folder movers lose the folder.
        "sl /fixture/x; cat f",
        "Set-Location /fixture/x; cat f",
        "pushd /fixture/x; cat f",
    ] {
        assert!(refuses(command, "f", false, root.path()), "{command}");
    }
}

#[test]
fn a_name_run_in_the_starting_folder_reads_as_before() {
    let root = tempfile::tempdir().unwrap();
    for (command, name) in [
        ("cat f", "f"),
        ("cat f; cd /fixture/x && cat g", "f"),
        ("cat f && cd /fixture/x", "f"),
        // A name no execution names: the readers' own joins, as before step 9.
        ("cd /fixture/x && cat g", "f"),
    ] {
        assert!(
            !refuses(command, name, false, root.path()),
            "{command}: {name}"
        );
    }
    assert!(refuses(
        "cat f; cd /fixture/x && cat g",
        "g",
        false,
        root.path()
    ));
}

/// Review of W1 (b), item 1: the judge's own read takes the command's leading
/// base, as `cd_resolve` does on Unix.
#[test]
fn the_judges_own_read_follows_the_leading_cd() {
    let root = tempfile::tempdir().unwrap();
    // After a leading literal `cd X` Unix shows X's file or refuses: refused.
    for command in [
        "cd /fixture/x && cat f",
        "cd /fixture/x; cat g",
        // An assumed leading base after other changes keeps W-02's checks.
        "cd /fixture/x; touch g; cat f",
    ] {
        assert!(refuses(command, "f", true, root.path()), "{command}");
    }
    // An unknown leading folder, or no leading `cd`: the starting folder's.
    for command in [
        "cd \"$D\" && cat f",
        "cat g; cd /fixture/x && cat f",
        "sl /fixture/x; cat f",
    ] {
        assert!(!refuses(command, "f", true, root.path()), "{command}");
    }
}

/// Review of W1 (b), item 2: a rooted name keeps today's answer, as Unix's
/// absolute branch does; so do an empty name and `~`.
#[test]
fn rooted_and_home_names_read_as_before() {
    let root = tempfile::tempdir().unwrap();
    let command = "cd /fixture/x && cat /fixture/x/f && cat '\\fixture\\f' && cat f";
    for name in ["", "   ", "~/f", "~", "/fixture/x/f", "\\fixture\\f"] {
        for tool in [false, true] {
            assert!(
                !refuses(command, name, tool, root.path()),
                "{name:?} {tool}"
            );
        }
    }
    // Surrounding spaces are the name's own.
    assert!(refuses(command, " f ", false, root.path()));
}

/// The Unix exception (review #14665): every `cd` names the starting folder
/// and nothing else moves it, so the command is its plain form.
#[cfg(unix)]
#[test]
fn a_cd_into_the_starting_folder_itself_reads_as_before() {
    let root = tempfile::tempdir().unwrap();
    let start = root.path().canonicalize().unwrap();
    let start = start.to_str().unwrap();
    for tool in [false, true] {
        assert!(!refuses(
            &format!("cd {start} && cat f"),
            "f",
            tool,
            root.path()
        ));
        assert!(!refuses(
            &format!("cd {start}; cat f"),
            "f",
            tool,
            root.path()
        ));
    }
    // Another folder anywhere in the command breaks it.
    assert!(refuses(
        &format!("cd {start} && cd /fixture/x && cat f"),
        "f",
        false,
        root.path()
    ));
    assert!(refuses(
        &format!("sl /fixture/x; cd {start}; cat f"),
        "f",
        false,
        root.path()
    ));
    // A name an argument command runs never takes the exception (the
    // `elsewhere` term): the same `find` without `-exec` reads as before.
    // (A remote command's words are not local executions, so never words.)
    assert!(!refuses(
        &format!("cd {start} && find . -name f"),
        "f",
        false,
        root.path()
    ));
    assert!(refuses(
        &format!("cd {start} && find . -exec cat f \\;"),
        "f",
        false,
        root.path()
    ));
}
