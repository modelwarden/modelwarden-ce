//! An unparsed shell dialect (PowerShell, cmd, an unsupported shell) is
//! `Partial` with one `UnparsedDialect` gap over its whole text, never
//! `Complete` with no executions (reviewer's trap, review #16294 `quiet`). The
//! other dialects and POSIX shell text are unchanged. Harmless marker text
//! only; nothing here is executed.

use mw_core::command_facts::cache::MAX_ENTRIES;
use mw_core::command_facts::model::INCOMPLETE_FLAG_KINDS;
use mw_core::command_facts::{CommandFacts, Completeness, Dialect, FactsCache, GapKind, analyze};
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

const TEXT: &str = "mwmarkercmd --go; sh -c 'mwmarkertwo'";

fn unparsed_gap_only(facts: &CommandFacts, text: &str) -> bool {
    facts.executions.is_empty()
        && matches!(
            &facts.completeness,
            Completeness::Partial(gaps) if gaps.len() == 1
                && gaps[0].kind == GapKind::UnparsedDialect
                && gaps[0].span.is_some_and(|span| span.start == 0 && span.end == text.len())
                && &*gaps[0].at_text == text
        )
}

fn unparsed_shells() -> [Dialect; 5] {
    [
        Dialect::PowerShell,
        Dialect::WindowsCmd,
        Dialect::UnsupportedShell("fish".to_string()),
        Dialect::UnsupportedShell("tcsh".to_string()),
        Dialect::UnsupportedShell("nix-shell".to_string()),
    ]
}

#[test]
fn an_unparsed_shell_is_partial_with_one_gap_over_its_text() {
    for dialect in unparsed_shells() {
        let facts = analyze(dialect.clone(), TEXT);
        assert!(unparsed_gap_only(&facts, TEXT), "{dialect:?}: {facts:?}");
        assert_eq!(facts.dialect, dialect);
        assert_eq!(facts.only_cd_targets, None);
    }
    // Empty text too: nothing was read, so nothing is known to run.
    assert!(unparsed_gap_only(&analyze(Dialect::PowerShell, ""), ""));
}

#[test]
fn the_gap_adds_no_incomplete_flag() {
    assert!(!INCOMPLETE_FLAG_KINDS.contains(&GapKind::UnparsedDialect));
}

#[test]
fn posix_shell_and_the_other_dialects_are_unchanged() {
    let shell = analyze(Dialect::PosixShell, "mwmarkercmd --go");
    assert_eq!(shell.completeness, Completeness::Complete);
    let programs: Vec<&str> = shell
        .executions
        .iter()
        .map(|execution| execution.program.normalized.as_str())
        .collect();
    assert_eq!(programs, ["mwmarkercmd"]);
    for dialect in [
        Dialect::Prose,
        Dialect::NotWrapped,
        Dialect::Editor,
        Dialect::InterpreterSource("python".to_string()),
    ] {
        let facts = analyze(dialect.clone(), TEXT);
        assert_eq!(facts.completeness, Completeness::Complete, "{dialect:?}");
        assert!(facts.executions.is_empty(), "{dialect:?}");
    }
}

/// Past the cache's entry cap an unparsed shell still gets its gap, never
/// `Complete` (the cap path used to say `Complete` for every non-POSIX key).
#[test]
fn the_cache_cap_path_gives_the_same_facts() {
    let cache = FactsCache::new();
    for index in 0..MAX_ENTRIES {
        cache.get(Dialect::PosixShell, &format!("mwmarkercmd {index}"));
    }
    for dialect in unparsed_shells() {
        let over = cache.get(dialect.clone(), TEXT);
        assert!(unparsed_gap_only(&over, TEXT), "{dialect:?}: {over:?}");
    }
    assert_eq!(
        cache.get(Dialect::Prose, TEXT).completeness,
        Completeness::Complete
    );
}

fn call(name: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "unparsed-dialect".into(),
        name: name.into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    }
}

/// review #16294: the chmod row still blocks under the PowerShell name, and the
/// gap by itself turns no harmless call into a Flag or an Ask.
#[test]
fn heuristic_verdicts_under_the_windows_tool_names() {
    let engine = HeuristicEngine::new();
    for name in ["PowerShell", "powershell", "pwsh", "cmd", "fish"] {
        assert!(
            matches!(
                engine.evaluate(&call(name, "chmod 4755 /tmp/mwmarker-file")),
                HeuristicVerdict::Block(ref rule) if rule.starts_with("chmod_suid")
            ),
            "{name}"
        );
    }
    for (name, text) in [
        ("PowerShell", r"Get-ChildItem C:\mwmarker-dir"),
        ("pwsh", "Get-Content mwmarker.txt"),
        ("cmd", r"dir C:\mwmarker-dir"),
        ("fish", "ls /tmp/mwmarker-dir"),
    ] {
        assert_eq!(
            engine.evaluate(&call(name, text)),
            HeuristicVerdict::Allow,
            "{name}: {text}"
        );
    }
}
