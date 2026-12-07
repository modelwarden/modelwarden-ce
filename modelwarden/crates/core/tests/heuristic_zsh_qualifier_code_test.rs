//! review #15061 (zsh fail-close): unquoted zsh glob-qualifier code
//! (`*(e:…:)` with any separator, `*(+fn)`) is not parsed into executions,
//! so a call that holds it goes to the Judge with its own reason instead of
//! passing as an ordinary allowed call. It is a last resort after D7, follows
//! D7's row (`off` disables it), and is never a hard block. All commands are
//! inert examples; none is run.

use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{
    COMMAND_ANALYSIS_INCOMPLETE, COMMAND_ANALYSIS_INCOMPLETE_COMMAND, HeuristicEngine, Pattern,
    PatternType, UNPARSED_ZSH_QUALIFIER_CODE,
};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "zsh-qualifier".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

const CODE: &[&str] = &[
    "ls *(e:'cd /var/tmp/mwfp':)",
    "ls *(eXtrueX)",
    "ls *(+mwfp_fn)",
    "print -l x*(Ne:true:)",
    "cd /var/tmp/mwfp && print -l *(Ne:'true':)",
    "zsh -fc 'print -l *(e:true:)'",
];

#[test]
fn unquoted_zsh_glob_code_goes_to_the_judge() {
    let engine = HeuristicEngine::new();
    for command in CODE {
        assert_eq!(
            engine.evaluate(&call(command)),
            HeuristicVerdict::Flag(UNPARSED_ZSH_QUALIFIER_CODE.into()),
            "{command}"
        );
    }
}

#[test]
fn quoted_text_and_plain_globs_stay_allowed() {
    let engine = HeuristicEngine::new();
    for command in [
        "ls '*(e:true:)'",
        "ls \"*(e:true:)\"",
        // (`*(.)`, `*(om[1])` and `(#q…)` are left out: `macos_process_sweep`'s
        // text matcher already flags them, with the same code as master
        // 9cadc2d6, before this vote; reported to worker-1, not traced here.)
        "ls *.rs",
        "git commit -m \"fix: $NAME (see the edge case)\"",
        "echo $(( (a+b) * 2 ))",
    ] {
        assert_eq!(
            engine.evaluate(&call(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

#[test]
fn it_follows_the_d7_row_but_never_blocks() {
    let off = HeuristicEngine::with_tier_overrides(BTreeMap::from([(
        COMMAND_ANALYSIS_INCOMPLETE.to_string(),
        PatternTier::Off,
    )]));
    let block = HeuristicEngine::with_tier_overrides(BTreeMap::from([(
        COMMAND_ANALYSIS_INCOMPLETE.to_string(),
        PatternTier::Block,
    )]));
    for command in CODE {
        assert_eq!(
            off.evaluate(&call(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
        assert_eq!(
            block.evaluate(&call(command)),
            HeuristicVerdict::Flag(UNPARSED_ZSH_QUALIFIER_CODE.into()),
            "{command}"
        );
    }
}

/// A same-name D7 row that is disabled (as the engine does with no judge and
/// unjudged flags denied or asked) disables the vote too.
#[test]
fn a_disabled_d7_row_disables_it() {
    let engine = HeuristicEngine::with_patterns(vec![Pattern {
        name: COMMAND_ANALYSIS_INCOMPLETE.into(),
        description: String::new(),
        pattern_type: PatternType::CommandMatch(vec![COMMAND_ANALYSIS_INCOMPLETE_COMMAND.into()]),
        risk_level: "medium".into(),
        enabled: "false".into(),
        allowed_dirs: None,
    }]);
    for command in CODE {
        assert_eq!(
            engine.evaluate(&call(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

#[test]
fn another_rules_flag_keeps_its_own_reason() {
    let engine = HeuristicEngine::new();
    let verdict = engine.evaluate(&call("sudo ls *(e:true:)"));
    assert!(
        matches!(&verdict, HeuristicVerdict::Flag(reason) if reason != UNPARSED_ZSH_QUALIFIER_CODE),
        "{verdict:?}"
    );
}
