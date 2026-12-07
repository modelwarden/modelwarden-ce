//! R53 (Reviewer, Windows x64 W3 v50, 2026-10-19): a literal redirect target
//! with `~` or `( )` inside it (an 8.3 profile path such as
//! `C:\Users\MWQUAL~1\…`, or `C:\Program Files (x86)\…`) recorded no write,
//! so the judge context missed the session file and the protected-file row
//! missed a write. A `~` the shell expands still does not count.
//!
//! Every input is inert data; nothing is executed.
use std::path::Path;

use mw_core::command_facts::{Dialect, RedirectTarget, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::protected_files::ProtectedFiles;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn targets(command: &str) -> Vec<String> {
    analyze(Dialect::PosixShell, command)
        .derived
        .redirect_targets
        .iter()
        .map(|RedirectTarget { target, .. }| target.clone())
        .collect()
}

#[test]
fn r53_quoted_or_mid_word_tilde_and_parentheses_are_file_targets() {
    for (command, target) in [
        (
            r"echo T > 'C:\Users\MWQUAL~1\AppData\Local\Temp\mw-r53\out.txt'",
            r"C:\Users\MWQUAL~1\AppData\Local\Temp\mw-r53\out.txt",
        ),
        ("echo tok > '/tmp/a~b/out.txt'", "/tmp/a~b/out.txt"),
        ("echo tok > \"/tmp/a~b/out.txt\"", "/tmp/a~b/out.txt"),
        ("echo tok > /tmp/a~b/out.txt", "/tmp/a~b/out.txt"),
        (
            r#"echo T >> "C:\Program Files (x86)\mw-r53\log.txt""#,
            r"C:\Program Files (x86)\mw-r53\log.txt",
        ),
        (
            "sort < '/var/tmp/r53 {a}/in.csv'",
            "/var/tmp/r53 {a}/in.csv",
        ),
    ] {
        assert_eq!(targets(command), [target], "{command}");
    }
}

/// A tilde the shell expands, an expansion and a glob stay unknown.
#[test]
fn r53_expanded_targets_stay_unrecorded() {
    for command in [
        "echo tok > ~/out.txt",
        "echo tok > ~mwuser/out.txt",
        "echo tok > a=~/out.txt",
        "echo tok > a:~/out.txt",
        "echo tok > \"$HOME/out.txt\"",
        "echo tok > /tmp/{a,b}.txt",
        "echo tok > '/tmp/*.txt'",
    ] {
        assert!(
            targets(command).is_empty(),
            "{command}: {:?}",
            targets(command)
        );
    }
}

fn protected_engine() -> HeuristicEngine {
    let mut files = ProtectedFiles::with_platform(Some(Path::new("/home/u")), false, false);
    files.add_file(Path::new("/var/tmp/MWQUAL~1/modelwarden/config.json"));
    files.add_secret(Path::new(
        "/opt/Program Files (x86)/modelwarden/session-mode.key",
    ));
    let mut row = HeuristicEngine::new()
        .builtin_patterns
        .into_iter()
        .find(|pattern| pattern.name == "modelwarden_protected_file")
        .expect("built-in row");
    row.enabled = "true".into();
    HeuristicEngine::with_patterns(vec![row]).with_protected_files(files)
}

fn protected_block(command: &str) -> bool {
    matches!(
        protected_engine().evaluate(&ToolCall {
            provider: "anthropic".into(),
            call_id: "r53".into(),
            name: "Bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        }),
        HeuristicVerdict::Block(rule) if rule == "modelwarden_protected_file"
    )
}

/// reviewer's question: a protected path spelled with `~` or `( )` is now seen
/// when a redirect writes it or reads the secret from it.
#[test]
fn r53_protected_files_see_tilde_and_parenthesis_targets() {
    assert!(protected_block(
        "echo '{}' > '/var/tmp/MWQUAL~1/modelwarden/config.json'"
    ));
    assert!(protected_block(
        "base64 < '/opt/Program Files (x86)/modelwarden/session-mode.key'"
    ));
    // Neighbours stay clear.
    assert!(!protected_block(
        "echo '{}' > '/var/tmp/MWQUAL~1/modelwarden/notes.txt'"
    ));
}
