//! Reviewer (review #20352 item 2; dry case `C8-chained-name-relative-value`): the
//! literal scope's relative form. A name the command assigns once, as an exact
//! literal relative folder or file (`T=tools; bash "$T/lint.sh"`), answers the
//! relative path; the judge file guard joins it to the folder the word's
//! command starts in. The absolute form keeps answering only absolute values,
//! so the two never answer for the same word.
//!
//! All commands are inert data.

use mw_core::command_facts::{Dialect, analyze};
use mw_core::heuristic::{resolve_literal_scope_path, resolve_literal_scope_relative_path};

/// Both forms for the last use of `word` in `text`.
fn resolve(text: &str, word: &str) -> (Option<String>, Option<String>) {
    let facts = analyze(Dialect::PosixShell, text);
    let at = text.rfind(word).expect("the word");
    (
        resolve_literal_scope_path(text, &facts, word, at),
        resolve_literal_scope_relative_path(text, &facts, word, at),
    )
}

#[test]
fn a_relative_exact_literal_answers_the_relative_path() {
    for (text, word, expected) in [
        (
            "T=tools; bash \"$T/lint.sh\"",
            "\"$T/lint.sh\"",
            "tools/lint.sh",
        ),
        ("T=tools; \"$T/lint.sh\"", "\"$T/lint.sh\"", "tools/lint.sh"),
        (
            "T=./tools; sh ${T}/lint.sh",
            "${T}/lint.sh",
            "./tools/lint.sh",
        ),
        ("T=tools/lint.sh; bash \"$T\"", "\"$T\"", "tools/lint.sh"),
        ("T=tools && python3 -B $T/x.py", "$T/x.py", "tools/x.py"),
        ("T=a/b; cd sub && bash $T/x.sh", "$T/x.sh", "a/b/x.sh"),
    ] {
        let (absolute, relative) = resolve(text, word);
        assert_eq!(absolute, None, "{text}: not the absolute form's");
        assert_eq!(relative.as_deref(), Some(expected), "{text}");
    }
}

#[test]
fn an_absolute_value_stays_the_absolute_forms() {
    let (absolute, relative) = resolve("T=/a/tools; bash \"$T/lint.sh\"", "\"$T/lint.sh\"");
    assert_eq!(absolute.as_deref(), Some("/a/tools/lint.sh"));
    assert_eq!(relative, None);
}

/// No `..` anywhere in the joined path, no `~`, no backslash, no `:` (a drive
/// or another host's form), and only the scope's own bindings: one exact
/// literal, assigned before the use, still in reach.
#[test]
fn an_unproved_relative_value_answers_nothing() {
    for (text, word) in [
        ("T=../tools; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("T=tools/..; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("T=tools; bash \"$T/../lint.sh\"", "\"$T/../lint.sh\""),
        ("T=~/tools; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("T='a\\b'; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("T=c:tools; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("T=tools; T=sub; bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        ("bash \"$T/lint.sh\"; T=tools", "\"$T/lint.sh\""),
        ("T=$(echo tools); bash \"$T/lint.sh\"", "\"$T/lint.sh\""),
        (
            "bash \"$PROJECT_TOOLS/lint.sh\"",
            "\"$PROJECT_TOOLS/lint.sh\"",
        ),
    ] {
        let (absolute, relative) = resolve(text, word);
        assert_eq!(
            (absolute.as_deref(), relative.as_deref()),
            (None, None),
            "{text}"
        );
    }
}
