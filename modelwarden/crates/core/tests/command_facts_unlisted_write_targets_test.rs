//! judge-glob-redirect-state (review #24645): write redirect targets that
//! `literal_target_path` refuses are kept apart in
//! `derived.unlisted_write_targets`, never in `redirect_targets`, so
//! `file_effects` and its other readers see nothing new. Text only.

use mw_core::command_facts::{Dialect, analyze};
use mw_core::file_effects::file_effects;

#[test]
fn glob_and_quoted_write_targets_are_kept_apart_from_file_effects() {
    let facts = analyze(
        Dialect::PosixShell,
        "printf x > /var/tmp/worker-g/out?.txt; echo y > 'q*.txt'; echo z >> \"/var/tmp/mw-[x]/a\"",
    );
    assert!(
        file_effects(&facts).is_empty(),
        "file_effects must not see unlisted targets: {:?}",
        file_effects(&facts)
    );
    assert!(
        facts.derived.redirect_targets.is_empty(),
        "{:?}",
        facts.derived.redirect_targets
    );
    let found: Vec<(&str, Option<&str>)> = facts
        .derived
        .unlisted_write_targets
        .iter()
        .map(|target| (target.value.as_str(), target.pattern.as_deref()))
        .collect();
    assert_eq!(
        found,
        [
            (
                "/var/tmp/worker-g/out?.txt",
                Some("/var/tmp/worker-g/out?.txt")
            ),
            ("q*.txt", None),
            ("/var/tmp/mw-[x]/a", None),
        ]
    );
}

/// review #24796 item 1: a glob character keeps its own quoting in the
/// pattern. A quoted or escaped `*`, `?` or `[` is a one-character class; an
/// unquoted one stays active; a word whose glob characters are all quoted is
/// a name only.
#[test]
fn a_mixed_quoted_glob_target_keeps_each_characters_quoting() {
    for (command, value, pattern) in [
        (
            "printf x > '/var/tmp/mw-[x]'/client.jso?",
            "/var/tmp/mw-[x]/client.jso?",
            Some("/var/tmp/mw-[[]x]/client.jso?"),
        ),
        (
            "printf x > \"/var/tmp/a*\"b?.txt",
            "/var/tmp/a*b?.txt",
            Some("/var/tmp/a[*]b?.txt"),
        ),
        (
            "printf x > /var/tmp/a\\?b*.txt",
            "/var/tmp/a?b*.txt",
            Some("/var/tmp/a[?]b*.txt"),
        ),
        ("printf x > /var/tmp/x/'a?'b", "/var/tmp/x/a?b", None),
        // review #24815 item 2: a quoted `$` is an ordinary character beside an
        // active glob. #24832 item 1: a class holding a quoted member (a
        // quoted `!` is a member, not a negation) becomes one `?`, so the rest
        // of the name stays; a `[` with no closing `]` is literal.
        (
            "printf x > '/var/tmp/mw-$x'/a?",
            "/var/tmp/mw-$x/a?",
            Some("/var/tmp/mw-$x/a?"),
        ),
        (
            "printf x > /var/tmp/x/client.[\\!j]son",
            "/var/tmp/x/client.[!j]son",
            Some("/var/tmp/x/client.?son"),
        ),
        (
            "printf x > /var/tmp/x/a[b'*'?",
            "/var/tmp/x/a[b*?",
            Some("/var/tmp/x/a[[]b[*]?"),
        ),
        // Item 1: a quoted leading `~` is a folder named `~`, kept apart from
        // the targets whose readers expand `~/`.
        ("printf x > '~/client.json'", "~/client.json", None),
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        let found: Vec<(&str, Option<&str>)> = facts
            .derived
            .unlisted_write_targets
            .iter()
            .map(|target| (target.value.as_str(), target.pattern.as_deref()))
            .collect();
        assert_eq!(found, [(value, pattern)], "{command}");
        assert!(
            facts.derived.redirect_targets.is_empty(),
            "{command}: {:?}",
            facts.derived.redirect_targets
        );
    }
}

#[test]
fn write_targets_that_expand_or_only_read_stay_out() {
    for command in [
        "printf x > $S/out?.txt",
        "printf x > out{a,b}.txt",
        "printf x > \"$(pwd)\"/x*.txt",
        "printf x > ~/x?.txt.$N",
        "cat < in?.txt",
        "cat <<'E?F'\nx\nE?F",
        "printf x > -n?",
        "printf x > \"$D\"/a?",
        "printf x > ~user/a?",
    ] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            facts.derived.unlisted_write_targets.is_empty(),
            "{command}: {:?}",
            facts.derived.unlisted_write_targets
        );
    }
}

/// review #24832 item 2: a quoted `~` input still reads a file, under a folder
/// named `~`, so it stays a read fact and an input redirect, named from the
/// working folder (`./~/…`) where no reader expands it to the home folder.
#[test]
fn a_quoted_tilde_input_stays_a_read_named_from_the_working_folder() {
    let facts = analyze(Dialect::PosixShell, "cat < '~/.aws/credentials'");
    assert_eq!(facts.derived.files_read, ["./~/.aws/credentials"]);
    let redirects: Vec<&str> = facts
        .derived
        .redirect_targets
        .iter()
        .map(|redirect| redirect.target.as_str())
        .collect();
    assert_eq!(redirects, ["./~/.aws/credentials"]);
    assert!(
        facts.derived.unlisted_write_targets.is_empty(),
        "{:?}",
        facts.derived.unlisted_write_targets
    );
}
