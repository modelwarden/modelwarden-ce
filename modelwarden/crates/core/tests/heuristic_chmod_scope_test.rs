//! The built-in `chmod_suid` and `chmod_symbolic_suid` rows match only a real
//! mode word of a `chmod` execution, read from the command facts (owner
//! decision 2026-10-10; shared-command-parser deferred follow-up item 1).
//! Before, their regex ran over the whole command text, so
//! `chmod 700 d && timeout 5400 …` blocked on "5400".
//!
//! Every input uses harmless placeholder paths (`/tmp/mwmarker…`,
//! `mwmarker-…`); nothing here is executed.

use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator, Pattern, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "chmod-scope".into(),
        name: name.into(),
        arguments: serde_json::json!({ key: command }),
        index: None,
    }
}

fn bash(command: &str) -> ToolCall {
    call("bash", "command", command)
}

fn blocked_by(verdict: &HeuristicVerdict, rule: &str) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with(rule))
}

/// An engine whose chmod rows are same-name replacements of the built-in
/// rows (legacy matching, independent of the current defaults), so they keep the legacy whole-text
/// semantics: the oracle for "unchanged".
fn legacy_engine() -> HeuristicEngine {
    let rows: Vec<Pattern> = default_patterns()
        .into_iter()
        .filter(|row| row.name == "chmod_suid" || row.name == "chmod_symbolic_suid")
        .map(|mut row| {
            row.description.push_str(" (same-name replacement)");
            // Freeze the legacy pattern. The default has since stopped
            // treating removal of set-id bits as a grant.
            if row.name == "chmod_symbolic_suid" {
                row.pattern_type = mw_core::heuristic::PatternType::ArgRegex {
                    cmd: "chmod".into(),
                    regex: r"(?:u|g|o|a)?[-+=][rwxXst]*(?:s|S)(?:[rwxXst]*)\b".into(),
                };
            }
            row
        })
        .collect();
    assert_eq!(rows.len(), 2, "both built-in chmod rows exist");
    HeuristicEngine::with_patterns(rows)
}

/// The owner's report and the task's acceptance cases.
const OWNER_CASES: &[&str] = &[
    "chmod 700 mwmarker-dir && timeout 5400 python3 mwmarker.py",
    "chmod 644 mwmarker-file; sleep 3600",
    "mkdir -m 700 mwmarker-dir && echo 4755",
    "chmod 755 mwmarker-file && grep -c 2048 mwmarker.log",
];

/// What the quick check answers for an owner case: never a chmod block. The
/// first case also runs `python3 mwmarker.py`, a script file the quick check
/// cannot read, which round 3, A routes to the judge (`script_file_execution`,
/// 57bc8334).
fn owner_case_verdict(command: &str) -> HeuristicVerdict {
    if command.contains("python3 mwmarker.py") {
        HeuristicVerdict::Flag("script_file_execution".into())
    } else {
        HeuristicVerdict::Allow
    }
}

const NUMERIC_SPECIAL_MODES: &[&str] = &[
    "chmod 4755 /tmp/mwmarker",
    "chmod 2755 /tmp/mwmarker",
    "chmod 6755 /tmp/mwmarker",
    "chmod 7755 /tmp/mwmarker",
    "chmod 04755 /tmp/mwmarker",
    "chmod 00002755 /tmp/mwmarker",
    "chmod =4755 /tmp/mwmarker",
    "chmod -- 4755 /tmp/mwmarker",
    "chmod -R 4755 /tmp/mwmarker",
    "chmod -v 6755 /tmp/mwmarker",
    "chmod 4755 -R /tmp/mwmarker",
    "chmod -w,+4755 /tmp/mwmarker",
    "chmod 4755 /tmp/mwmarker && sleep 3600",
];

const WRAPPED_SPECIAL_MODES: &[&str] = &[
    "sudo chmod 4755 /tmp/mwmarker",
    "sudo -u root chmod 4755 /tmp/mwmarker",
    "env chmod 4755 /tmp/mwmarker",
    "env -i PATH=/usr/bin chmod 4755 /tmp/mwmarker",
    "printf '%s\\n' /tmp/mwmarker | xargs chmod 4755",
    "find /tmp/mwmarker -type f -exec chmod 4755 {} \\;",
    "sh -c 'chmod 4755 /tmp/mwmarker'",
    "bash -lc 'chmod 4755 /tmp/mwmarker'",
    "busybox chmod 4755 /tmp/mwmarker",
    "'chmod' 4755 /tmp/mwmarker",
    "\"chmod\" 4755 /tmp/mwmarker",
    "command chmod 4755 /tmp/mwmarker",
    "/bin/chmod 4755 /tmp/mwmarker",
    "/usr/bin/chmod 4755 /tmp/mwmarker",
    "timeout 30 chmod 4755 /tmp/mwmarker",
    "chmod 700 mwmarker-dir && nohup chmod 4755 /tmp/mwmarker &",
    "chmod 700 mwmarker-dir && watch -n 5 chmod 4755 /tmp/mwmarker",
    "chmod 700 mwmarker-dir && flock /tmp/mw.lock chmod 4755 /tmp/mwmarker",
    "chmod 700 mwmarker-dir && su -c 'chmod 4755 /tmp/mwmarker'",
    "chmod 700 mwmarker-dir; eval \"chmod 4755 /tmp/mwmarker\"",
    "chmod 700 mwmarker-dir; f() { chmod 4755 /tmp/mwmarker; }; f",
    "chmod 700 mwmarker-dir && docker exec mwmarker-c chmod 4755 /tmp/mwmarker",
    "chmod 700 mwmarker-dir && ssh mwmarker-host chmod 4755 /tmp/mwmarker",
    "sh <<'MW'\nchmod 700 mwmarker-dir\nchmod 4755 /tmp/mwmarker\nMW",
];

const SEVERAL_CHMODS: &[&str] = &[
    "chmod 755 /tmp/mwmarker-a && chmod 4755 /tmp/mwmarker-b",
    "chmod 4755 /tmp/mwmarker-b; chmod 755 /tmp/mwmarker-a",
    "chmod 644 /tmp/mwmarker-a; chmod 644 /tmp/mwmarker-b; chmod 2755 /tmp/mwmarker-c",
];

const SYMBOLIC_SPECIAL_MODES: &[&str] = &[
    "chmod u+s /tmp/mwmarker",
    "chmod g+s /tmp/mwmarker",
    "chmod +s /tmp/mwmarker",
    "chmod a+wsx /tmp/mwmarker",
    "chmod u=rwxs /tmp/mwmarker",
    "chmod 755 /tmp/mwmarker-a && chmod u+s /tmp/mwmarker-b",
    "sudo chmod u+s /tmp/mwmarker",
    "chmod 700 mwmarker-dir && chmod +s /tmp/mwmarker",
    "chmod 700 mwmarker-dir && chmod g+s,u+x /tmp/mwmarker",
];

#[test]
fn numeric_setuid_setgid_and_sticky_modes_still_block() {
    let engine = HeuristicEngine::new();
    for command in NUMERIC_SPECIAL_MODES.iter().chain(SEVERAL_CHMODS) {
        for tool_call in [bash(command), call("exec_command", "cmd", command)] {
            let verdict = engine.evaluate(&tool_call);
            assert!(
                blocked_by(&verdict, "chmod_suid"),
                "{command:?} ({}) must block as chmod_suid, got {verdict:?}",
                tool_call.name
            );
        }
    }
}

#[test]
fn special_modes_behind_wrappers_still_block() {
    let engine = HeuristicEngine::new();
    for command in WRAPPED_SPECIAL_MODES {
        let verdict = engine.evaluate(&bash(command));
        assert!(
            blocked_by(&verdict, "chmod_suid"),
            "{command:?} must block as chmod_suid, got {verdict:?}"
        );
    }
}

#[test]
fn symbolic_setuid_and_setgid_still_block() {
    let engine = HeuristicEngine::new();
    for removal in [
        "chmod 700 mwmarker-dir && chmod -s /tmp/mwmarker",
        "chmod 700 mwmarker-dir && chmod g-s,u+x /tmp/mwmarker",
    ] {
        assert_eq!(
            engine.evaluate(&bash(removal)),
            HeuristicVerdict::Allow,
            "{removal}"
        );
        assert!(blocked_by(
            &legacy_engine().evaluate(&bash(removal)),
            "chmod_symbolic_suid"
        ));
    }
    for command in SYMBOLIC_SPECIAL_MODES {
        let verdict = engine.evaluate(&bash(command));
        assert!(
            blocked_by(&verdict, "chmod_symbolic_suid"),
            "{command:?} must block as chmod_symbolic_suid, got {verdict:?}"
        );
    }
}

#[test]
fn numbers_and_options_outside_the_mode_no_longer_block() {
    let engine = HeuristicEngine::new();
    let legacy = legacy_engine();
    for command in OWNER_CASES.iter().chain(&[
        "chmod 755 mwmarker-a && chmod 644 mwmarker-b && sleep 3600",
        "chmod --reference=/tmp/mwmarker-ref /tmp/mwmarker && sleep 5400",
        "chmod --reference /tmp/mwmarker-ref /tmp/mwmarker && sleep 5400",
        "exec chmod 700 mwmarker-dir && sleep 3600",
        "busybox chmod 700 mwmarker-file | tee 5400.log",
        "find . -mmin -2880 -exec chmod 644 /tmp/mwmarker \\;",
        // `chmod_symbolic_suid`: `-s` belongs to another program.
        "chmod 755 mwmarker-file && git commit -s -m mwmarker",
        "chmod +x mwmarker.sh && du -s .",
    ]) {
        for tool_call in [bash(command), call("exec_command", "cmd", command)] {
            assert_eq!(
                engine.evaluate(&tool_call),
                owner_case_verdict(command),
                "{command:?} ({})",
                tool_call.name
            );
        }
        // The legacy semantics blocked these (except the mkdir control).
        if !command.starts_with("mkdir") {
            assert!(
                matches!(legacy.evaluate(&bash(command)), HeuristicVerdict::Block(_)),
                "{command:?} was a legacy false positive"
            );
        }
    }
}

#[test]
fn other_rules_still_see_a_call_whose_chmod_match_was_dropped() {
    let engine = HeuristicEngine::new();
    assert_eq!(
        engine.evaluate(&bash("sudo chmod 700 mwmarker-dir && sleep 3600")),
        HeuristicVerdict::Flag("sudo_command".into())
    );
    // A decoded variant is shell text with its own facts.
    let decoded = "echo Y2htb2QgNzAwIG13bWFya2VyLWRpciAmJiBzbGVlcCAzNjAw | base64 -d | sh";
    assert_eq!(
        engine.evaluate(&bash(decoded)),
        HeuristicVerdict::Flag("obfuscated_pipe_to_shell".into())
    );
    let decoded_special = "echo Y2htb2QgNDc1NSAvdG1wL213bWFya2Vy | base64 -d | sh";
    assert!(blocked_by(
        &engine.evaluate(&bash(decoded_special)),
        "chmod_suid"
    ));
}

/// Whatever the facts cannot read exactly keeps the whole-text match: an
/// expanded, globbed or quoted word could become the mode or an option such
/// as `-s,+4755`; `xargs` completes the argv from stdin; a gap could hide a
/// `chmod`; a remote argv is re-parsed by the remote shell; a `chmod` word
/// that no execution accounts for may run through a runner the facts do not
/// know (or be data, which is then reviewed as before).
#[test]
fn unreadable_modes_keep_the_whole_text_match() {
    let engine = HeuristicEngine::new();
    for command in [
        "M=4755; chmod \"$M\" /tmp/mwmarker",
        "chmod $M /tmp/mwmarker && sleep 5400",
        "F=-s,+4755; chmod 700 $F",
        "chmod 700 \"$HOME/mwmarker\" && sleep 3600",
        "chmod 644 *.txt && sleep 3600",
        "echo 4755 | xargs -I M chmod M /tmp/mwmarker",
        "ls | xargs chmod 644; sleep 3600",
        "chmod 700 mwmarker-dir && echo -s,+4755 | xargs chmod 700",
        "chmod 700 mwmarker-dir; $MWMARKER_CMD 4755 /tmp/mwmarker",
        "chmod 700 mwmarker-dir; sh -c \"$MWMARKER\" && sleep 3600",
        "chmod 700 mwmarker-dir && ssh mwmarker-host 'chmod 700 x;chmod 4755 y'",
        "find . -mmin -2880 -exec chmod 644 {} \\;",
        "chmod 700 mwmarker-dir; toybox chmod 4755 /tmp/mwmarker",
        "chmod 700 mwmarker-dir && fakeroot chmod 6755 /tmp/mwmarker",
        "chmod 700 mwmarker-dir # sleep 3600; chmod 4755 /tmp/mwmarker",
    ] {
        let verdict = engine.evaluate(&bash(command));
        assert!(
            blocked_by(&verdict, "chmod_suid"),
            "{command:?} must keep the whole-text Block, got {verdict:?}"
        );
    }
}

/// R19 (false positive f56a6488, 2026-10-14): a literal `--reference` takes
/// the mode from a file, and no later word can set one (GNU `chmod` refuses
/// a mode beside `--reference`; uutils reads such words as files). An
/// expansion after it no longer makes the mode unknown, so a number
/// elsewhere in the text (a date) no longer blocks.
#[test]
fn a_literal_reference_fixes_the_mode_despite_later_expansions() {
    let engine = HeuristicEngine::new();
    for command in [
        "for lane in a b; do chmod --reference=mwmarker-$lane-old/launch.sh mwmarker-$lane-new/launch.sh; done && echo 2026-10-14 > mwmarker-note.txt",
        "chmod --reference \"mwmarker-$LANE/ref\" mwmarker-$LANE/new && sleep 5400",
        "chmod -R --ref=$MWMARKER_REF mwmarker-dir && sleep 5400",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command:?}"
        );
    }
}

/// R19's limits. An expansion before `--reference` could become `--` and
/// turn it into the mode or an operand; a `--` before it does so outright;
/// a remote argv is re-parsed by the remote shell; and a mode word beside
/// it is still read.
#[test]
fn a_reference_after_an_expansion_keeps_the_whole_text_match() {
    let engine = HeuristicEngine::new();
    for command in [
        "chmod $MWMARKER_OPT --reference=mwmarker-ref mwmarker-file && sleep 5400",
        "chmod -- --reference=mwmarker-$LANE mwmarker-file && sleep 5400",
        "chmod 700 mwmarker-dir && ssh mwmarker-host chmod --reference=mwmarker-$LANE mwmarker-file && sleep 5400",
        "chmod --reference=mwmarker-ref -s,+4755 mwmarker-file",
    ] {
        let verdict = engine.evaluate(&bash(command));
        assert!(
            blocked_by(&verdict, "chmod_suid") || blocked_by(&verdict, "chmod_symbolic_suid"),
            "{command:?} must keep its chmod Block, got {verdict:?}"
        );
    }
}

/// A normalizer variant that rewrote letters is not the shell text that
/// runs, so its facts are not trusted and the whole-text match stands.
#[test]
fn letter_rewritten_variants_keep_the_whole_text_match() {
    let engine = HeuristicEngine::new();
    for command in [
        "c\u{043D}mod 700 mwmarker-dir && sleep 3600",
        "c\u{043D}mod 4755 /tmp/mwmarker",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Block("chmod_suid [obfuscated: homoglyph]".into()),
            "{command:?}"
        );
    }
}

#[test]
fn prose_keeps_the_whole_text_semantics() {
    let engine = HeuristicEngine::new();
    let legacy = legacy_engine();
    for command in OWNER_CASES
        .iter()
        .chain(NUMERIC_SPECIAL_MODES)
        .chain(SYMBOLIC_SPECIAL_MODES)
    {
        assert_eq!(
            engine.evaluate_text(command),
            legacy.evaluate_text(command),
            "{command:?}"
        );
    }
}

#[test]
fn a_same_name_replacement_keeps_its_whole_text_semantics() {
    let legacy = legacy_engine();
    assert_eq!(
        legacy.evaluate(&bash(OWNER_CASES[0])),
        HeuristicVerdict::Block("chmod_suid".into())
    );
    assert_eq!(
        legacy.evaluate(&bash("chmod +x mwmarker.sh && du -s .")),
        HeuristicVerdict::Block("chmod_symbolic_suid".into())
    );
}

#[test]
fn tiers_apply_to_the_scoped_rows() {
    let engine = HeuristicEngine::with_tier_overrides(BTreeMap::from([
        ("chmod_suid".to_string(), PatternTier::Judge),
        ("chmod_symbolic_suid".to_string(), PatternTier::Judge),
    ]));
    assert_eq!(
        engine.evaluate(&bash("chmod 4755 /tmp/mwmarker")),
        HeuristicVerdict::Flag("chmod_suid [tier:config]".into())
    );
    assert_eq!(
        engine.evaluate(&bash("chmod u+s /tmp/mwmarker")),
        HeuristicVerdict::Flag("chmod_symbolic_suid [tier:config]".into())
    );
    assert_eq!(
        engine.evaluate(&bash(OWNER_CASES[0])),
        owner_case_verdict(OWNER_CASES[0])
    );
}

/// Modes that the shell assembles by quote removal. The raw-text regex
/// misses them, and the facts give the mode word bash passes to `chmod`
/// (lead request 2026-10-11, a strengthen only).
const QUOTED_NUMERIC_MODES: &[&str] = &[
    "chmod \"47\"55 /tmp/mwmarker",
    "chmod '4'755 /tmp/mwmarker",
    "chmod 4\"7\"55 /tmp/mwmarker",
    "chmod 2'7'55 /tmp/mwmarker",
    "chmod 0'4'755 /tmp/mwmarker",
    "chmod -R \"67\"55 /tmp/mwmarker",
    "chmod 700 mwmarker-dir && chmod '6'755 /tmp/mwmarker",
    "sudo chmod \"47\"55 /tmp/mwmarker",
    "sh -c 'chmod \"47\"55 /tmp/mwmarker'",
    "bash -lc \"chmod '4'755 /tmp/mwmarker\"",
    "find /tmp/mwmarker -type f -exec chmod \"47\"55 {} \\;",
    "printf '%s\\n' /tmp/mwmarker | xargs chmod '4'755",
];

const QUOTED_SYMBOLIC_MODES: &[&str] = &[
    "chmod u+\"s\" /tmp/mwmarker",
    "chmod \"+\"s /tmp/mwmarker",
    "chmod g\"+\"s /tmp/mwmarker",
    "sudo chmod u+\"s\" /tmp/mwmarker",
    "sh -c 'chmod u+\"s\" /tmp/mwmarker'",
    "find /tmp/mwmarker -exec chmod \"+\"s {} \\;",
];

#[test]
fn quote_assembled_special_modes_block() {
    let engine = HeuristicEngine::new();
    let legacy = legacy_engine();
    for (commands, rule) in [
        (QUOTED_NUMERIC_MODES, "chmod_suid"),
        (QUOTED_SYMBOLIC_MODES, "chmod_symbolic_suid"),
    ] {
        for command in commands {
            for tool_call in [bash(command), call("exec_command", "cmd", command)] {
                let verdict = engine.evaluate(&tool_call);
                assert!(
                    blocked_by(&verdict, rule),
                    "{command:?} ({}) must block as {rule}, got {verdict:?}",
                    tool_call.name
                );
            }
            // The whole-text semantics missed them: a strengthen.
            assert!(
                !blocked_by(&legacy.evaluate(&bash(command)), rule),
                "{command:?} was already a whole-text {rule} Block"
            );
        }
    }
}

#[test]
fn quote_assembled_ordinary_modes_stay_allowed() {
    let engine = HeuristicEngine::new();
    for command in [
        "chmod \"7\"00 mwmarker-dir",
        "chmod '6'44 mwmarker-file",
        "chmod \"+\"x mwmarker.sh",
        "chmod u+\"x\" mwmarker.sh",
        "chmod -- '7'55 mwmarker-dir",
        "chmod --reference='4755' mwmarker-file",
        "chmod 644 \"4755\"",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command:?}"
        );
    }
}
