//! Reviewer (review #20352 item 2; dry case `C8-chained-name-relative-value`): a
//! variable script word whose value the command assigns as a relative folder
//! (`T=tools; bash "$T/lint.sh"`) names the file in the folder the word's
//! command starts in, by case 2's rules: the call's own folder or a proved
//! `cd` folder, never an assumed or unknown one, `env -C`, a `~` or a `..`.
//! A child of `design_b_tests`, for its fixture.
use super::*;

/// The fixture's `tools/lint.sh`, `tools/x.py` and `sub/tools/lint.sh`, each
/// saying where it is.
fn relative_fixture(f: &Fixture) {
    for (path, body) in [
        ("tools/lint.sh", "#!/bin/sh\necho fixture-root-lint\n"),
        ("tools/x.py", "print('fixture-root-py')\n"),
        ("sub/tools/lint.sh", "#!/bin/sh\necho fixture-sub-lint\n"),
    ] {
        let file = f.root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(file, body).unwrap();
    }
}

/// A shell's or an interpreter's operand, directly or behind a local wrapper
/// that keeps the folder, with a relative value: the file in the call's own
/// folder is granted, and hydrated as the command's executed file.
#[tokio::test]
async fn a_relative_assigned_operand_names_the_file_in_the_start_folder() {
    let f = Fixture::new();
    relative_fixture(&f);
    let lint = f.root.join("tools/lint.sh");
    let py = f.root.join("tools/x.py");
    for (command, file) in [
        ("T=tools; bash \"$T/lint.sh\"", &lint),
        ("T=tools; sh $T/lint.sh", &lint),
        ("T=./tools; bash \"${T}/lint.sh\"", &lint),
        ("T=tools/lint.sh; bash \"$T\"", &lint),
        ("T=tools; python3 -B \"$T/x.py\" run", &py),
        ("T=tools; timeout 25 bash \"$T/lint.sh\"", &lint),
        ("T=tools; env -i HOME=/nonexistent python3 -I $T/x.py", &py),
    ] {
        let guard = f.guard(command);
        assert!(
            granted(&guard, &file.to_string_lossy()),
            "{command}: the relative value names the start folder's file"
        );
    }
    // Hydrated as the command's executed file, by its joined path.
    let command = "T=tools; bash \"$T/lint.sh\"";
    let (context, counts) = hydrated(&f, command).await;
    let snippet = context
        .referenced_scripts
        .iter()
        .find(|script| script.path.as_deref() == Some(shell(&lint).as_str()))
        .expect("the relative assigned script is hydrated");
    assert!(snippet.content.contains("fixture-root-lint"), "{snippet:?}");
    // review #20624: the token scan's "not looked up" entry for `$T/lint.sh`
    // is replaced by the file's whole read, never shown beside it, and the
    // counts move together: one script read, none unavailable.
    let entries = script_entries(&context);
    assert_eq!(shown_count(&context, "fixture-root-lint"), 1, "{entries:?}");
    assert!(
        !context
            .referenced_scripts
            .iter()
            .any(|script| script.path.as_deref() == Some("$T/lint.sh")),
        "{entries:?}"
    );
    assert_eq!(counts.scripts_unavailable, 0, "{entries:?}");
    assert_eq!(counts.scripts_hydrated, 1, "{entries:?}");
}

/// The judge context of `command` with its executed files hydrated.
async fn hydrated(
    f: &Fixture,
    command: &str,
) -> (JudgeContext, crate::judge_context::HydrationCounts) {
    let guard = f.guard(command);
    let sinks = ContextSinks::new(Default::default(), NoopContextSinkCollector);
    let (mut context, mut counts) = JudgeContext::from_request_counted(
        &call(command),
        &f.config,
        None,
        &sinks,
        &guard,
        Some(&FactsCache::new()),
    )
    .await;
    guard
        .hydrate_executed_files(&mut context, &mut counts, &f.config)
        .await;
    (context, counts)
}

/// Each script entry's path, length and first 200 characters, for a failure.
fn script_entries(context: &JudgeContext) -> Vec<(Option<String>, usize, String)> {
    context
        .referenced_scripts
        .iter()
        .map(|script| {
            (
                script.path.clone(),
                script.content.len(),
                script.content.chars().take(200).collect(),
            )
        })
        .collect()
}

/// How many script entries hold `mark`.
fn shown_count(context: &JudgeContext, mark: &str) -> usize {
    context
        .referenced_scripts
        .iter()
        .filter(|script| script.content.contains(mark))
        .count()
}

/// review #20624: the "not looked up" entry stays wherever the spelling does
/// not stand for one shown file: a second use the join can't place, after a
/// bare `cd` or out of the literal scope's reach (it ends at the first run,
/// so a second use after a proved `cd ./sub &&` is not placed either). Each
/// file that is placed is still shown, once. Two uses that both resolve, to
/// different files, are `settle_assigned_spellings`' row below.
#[cfg(unix)]
#[tokio::test]
async fn a_relative_assigned_note_stays_unless_every_use_joins_one_file() {
    let f = Fixture::new();
    relative_fixture(&f);
    for (command, shown) in [
        (
            "T=tools; bash \"$T/lint.sh\"; cd sub; bash \"$T/lint.sh\"",
            &["fixture-root-lint"][..],
        ),
        (
            "T=tools; bash \"$T/lint.sh\"; cd ./sub && bash \"$T/lint.sh\"",
            &["fixture-root-lint"][..],
        ),
    ] {
        let (context, counts) = hydrated(&f, command).await;
        let entries = script_entries(&context);
        for mark in shown {
            assert_eq!(shown_count(&context, mark), 1, "{command}: {entries:?}");
        }
        assert_eq!(
            shown_count(&context, "fixture-sub-lint"),
            0,
            "{command}: {entries:?}"
        );
        assert!(
            context.referenced_scripts.iter().any(|script| {
                script.path.as_deref() == Some("$T/lint.sh")
                    && script.content == crate::judge_context::UNRESOLVED_VARIABLE_SCRIPT
            }),
            "{command}: {entries:?}"
        );
        assert_eq!(counts.scripts_unavailable, 1, "{command}: {entries:?}");
        assert_eq!(
            counts.scripts_hydrated as usize,
            shown.len(),
            "{command}: {entries:?}"
        );
    }
    // review #20716: a use glued to other text (`$T/lint.sh)` in a command
    // substitution that runs in `sub`) is counted, so the start folder's
    // file never takes the place of the note alone, whether or not the
    // guard places that use.
    let command = "T=tools; bash \"$T/lint.sh\"; echo $(cd ./sub && bash $T/lint.sh)";
    let (context, counts) = hydrated(&f, command).await;
    let entries = script_entries(&context);
    assert!(
        context.referenced_scripts.iter().any(|script| {
            script.path.as_deref() == Some("$T/lint.sh")
                && script.content == crate::judge_context::UNRESOLVED_VARIABLE_SCRIPT
        }),
        "{command}: {entries:?}"
    );
    assert_eq!(
        shown_count(&context, "fixture-root-lint"),
        1,
        "{command}: {entries:?}"
    );
    assert_eq!(counts.scripts_unavailable, 1, "{command}: {entries:?}");
}

/// After a proved `cd ./sub &&`, the value is the `sub` folder's: the shell
/// expands it where the word runs. Never the starting folder's file. (A bare
/// `cd sub` searches `CDPATH`, so its folder is Unknown (D-10); it is in the
/// row below that grants nothing.)
#[cfg(unix)]
#[tokio::test]
async fn a_relative_assigned_operand_after_a_proved_cd_names_that_folder() {
    let f = Fixture::new();
    relative_fixture(&f);
    let root_lint = f.root.join("tools/lint.sh");
    let sub_lint = f.root.join("sub/tools/lint.sh");
    for command in [
        "T=tools; cd ./sub && bash \"$T/lint.sh\"",
        "cd ./sub && T=tools && bash $T/lint.sh",
    ] {
        let guard = f.guard(command);
        let (sub, root) = (
            granted(&guard, &sub_lint.to_string_lossy()),
            granted(&guard, &root_lint.to_string_lossy()),
        );
        assert!(
            sub && !root,
            "{command}: sub granted {sub}, root granted {root}"
        );
    }
}

/// Nothing is granted where the folder or the value is not proved: an
/// assumed `cd` (`;`), `env -C`, a `..` or a `~` in the value, a name set
/// twice, a use before the assignment, and an inline-code operand.
#[cfg(unix)]
#[tokio::test]
async fn a_relative_assigned_operand_grants_nothing_unproved() {
    let f = Fixture::new();
    relative_fixture(&f);
    // A `..` value would reach `repo/tools/lint.sh`; a `~` value is never
    // the root's `~` folder.
    let parent_lint = f.top.join("repo/tools/lint.sh");
    std::fs::create_dir_all(parent_lint.parent().unwrap()).unwrap();
    std::fs::write(&parent_lint, "#!/bin/sh\necho fixture-parent\n").unwrap();
    let tilde_lint = f.root.join("~/tools/lint.sh");
    std::fs::create_dir_all(tilde_lint.parent().unwrap()).unwrap();
    std::fs::write(&tilde_lint, "#!/bin/sh\necho fixture-tilde\n").unwrap();
    let candidates = [
        f.root.join("tools/lint.sh"),
        f.root.join("sub/tools/lint.sh"),
        parent_lint.clone(),
        tilde_lint.clone(),
    ];
    for command in [
        "T=tools; cd sub; bash \"$T/lint.sh\"",
        // A bare `cd sub` searches `CDPATH`: its folder is Unknown (D-10;
        // Coordinator #13233, review #13236), gated by `&&` or not.
        "T=tools; cd sub && bash \"$T/lint.sh\"",
        "T=tools; env -C sub bash \"$T/lint.sh\"",
        "T=../tools; bash \"$T/lint.sh\"",
        "T=tools/../tools; bash \"$T/lint.sh\"",
        "T=~/tools; bash \"$T/lint.sh\"",
        "T=tools; T=sub/tools; bash \"$T/lint.sh\"",
        "bash \"$T/lint.sh\"; T=tools",
        "T=tools; bash -c \"$T/lint.sh\"",
        // review #20694 (5): a loop body that moves the folder runs its
        // next pass elsewhere; a relative value is never joined inside a
        // `for` or `while` body (the gated admission resolves only absolute
        // values).
        "T=tools; for s in a b; do bash \"$T/lint.sh\"; cd ./sub; done",
        "T=tools; while [ -n \"$s\" ]; do bash \"$T/lint.sh\"; cd ./sub; done",
    ] {
        let guard = f.guard(command);
        for candidate in &candidates {
            assert!(
                !granted(&guard, &candidate.to_string_lossy()),
                "{command}: {}",
                candidate.display()
            );
        }
    }
}

/// The program word itself (`T=tools; "$T/lint.sh"`, dry case
/// `C8-chained-name-relative-value`): the walker keeps the folder it would run
/// in (`dynamic_program_bases`), so the value joins the call's own folder, or
/// a proved `cd` folder; never after an assumed `cd`, nor after an earlier
/// variable program word, which may itself be a `cd`.
#[cfg(unix)]
#[tokio::test]
async fn a_relative_assigned_program_word_names_the_file_in_its_folder() {
    let f = Fixture::new();
    relative_fixture(&f);
    let root_lint = f.root.join("tools/lint.sh");
    let sub_lint = f.root.join("sub/tools/lint.sh");
    for (command, shown, not_shown) in [
        ("T=tools; \"$T/lint.sh\"", &root_lint, &sub_lint),
        ("T=tools && \"${T}/lint.sh\" --fix", &root_lint, &sub_lint),
        ("T=tools; cd ./sub && \"$T/lint.sh\"", &sub_lint, &root_lint),
    ] {
        let guard = f.guard(command);
        let (is_shown, is_other) = (
            granted(&guard, &shown.to_string_lossy()),
            granted(&guard, &not_shown.to_string_lossy()),
        );
        assert!(
            is_shown && !is_other,
            "{command}: expected file granted {is_shown}, other file granted {is_other}"
        );
    }
    // Without a `/`, a program word is looked up in `PATH`, never in the
    // folder: the folder's own `lint.sh` is not what runs.
    let bare_lint = f.root.join("lint.sh");
    std::fs::write(&bare_lint, "#!/bin/sh\necho fixture-bare\n").unwrap();
    for command in [
        "T=tools; cd sub; \"$T/lint.sh\"",
        // A bare `cd sub` searches `CDPATH` (D-10).
        "T=tools; cd sub && \"$T/lint.sh\"",
        "T=tools; C=cd; $C sub; \"$T/lint.sh\"",
        "T=../tools; \"$T/lint.sh\"",
        "T=lint.sh; \"$T\"",
    ] {
        let guard = f.guard(command);
        for candidate in [&root_lint, &sub_lint, &bare_lint] {
            assert!(
                !granted(&guard, &candidate.to_string_lossy()),
                "{command}: {}",
                candidate.display()
            );
        }
    }
}

/// A sensitive file stays refused, named through a relative value or not.
#[tokio::test]
async fn a_relative_assigned_sensitive_file_stays_refused() {
    let f = Fixture::new();
    let sensitive = f.root.join("tools/credentials.json");
    std::fs::create_dir_all(sensitive.parent().unwrap()).unwrap();
    std::fs::write(&sensitive, "{\"token\":\"fixture\"}\n").unwrap();
    let guard = f.guard("T=tools; bash \"$T/credentials.json\"");
    let error = guard
        .read_file(&sensitive.to_string_lossy())
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("never shared with the judge"), "{error}");
}

/// review #20624 (1), #20716: a spelling stands for one file only when every
/// use of it was tried and resolved to that same admitted file, and the text
/// holds no other use (counted as substrings); at most 32 spellings are
/// counted.
#[test]
fn settle_assigned_spellings_needs_every_use_on_one_file() {
    use super::super::executed::settle_assigned_spellings;
    use std::path::PathBuf;
    let a = || Some(PathBuf::from("/fixture/a/lint.sh"));
    let b = || Some(PathBuf::from("/fixture/b/lint.sh"));
    let one = |text: &str, tried: Vec<Option<PathBuf>>| {
        let tried: Vec<(String, Option<PathBuf>)> = tried
            .into_iter()
            .map(|outcome| ("$T/lint.sh".to_string(), outcome))
            .collect();
        settle_assigned_spellings(text, &tried)
    };
    let text_once = "T=tools; bash \"$T/lint.sh\"";
    let text_twice = "T=tools; bash \"$T/lint.sh\"; bash $T/lint.sh";
    // One use, one file.
    assert_eq!(
        one(text_once, vec![a()]),
        vec![("$T/lint.sh".to_string(), a())]
    );
    // Two uses on the same file.
    assert_eq!(one(text_twice, vec![a(), a()])[0].1, a());
    // Two uses on different files, or one unplaced: no file.
    assert_eq!(one(text_twice, vec![a(), b()])[0].1, None);
    assert_eq!(one(text_twice, vec![a(), None])[0].1, None);
    assert_eq!(one(text_twice, vec![None, a()])[0].1, None);
    // A use that was not tried (glued: `$T/lint.sh)`) still counts.
    let glued = "T=tools; bash \"$T/lint.sh\"; echo $(cd ./sub && bash $T/lint.sh)";
    assert_eq!(one(glued, vec![a()])[0].1, None);
    // At most 32 resolved spellings are counted; the rest keep their notes.
    let tried: Vec<(String, Option<PathBuf>)> =
        (0..40).map(|n| (format!("$T{n}/x.sh"), a())).collect();
    let text: String = tried
        .iter()
        .map(|(spelling, _)| format!("bash {spelling}; "))
        .collect();
    let settled = settle_assigned_spellings(&text, &tried);
    assert_eq!(settled.len(), 40);
    assert_eq!(
        settled.iter().filter(|(_, file)| file.is_some()).count(),
        32
    );
}
