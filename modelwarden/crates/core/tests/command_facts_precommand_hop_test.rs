//! zsh's precommand modifiers as hops (reviewer's hop probes 1 and 2; Reviewer
//! #16938, #17520; review #16939, #17522; review #17518): a rule keyed on a
//! program word must see the program behind `noglob`, `nocorrect`, `-` and
//! `repeat COUNT`, in every order and spelling, in both readers (the token
//! reader and the walker's executions). Every command here is inert: an
//! `rmdir` of a folder named by a marker, or a program's `--help`. Nothing
//! is run; built-in destructive rules keep their own unit rows.
use mw_core::command_facts::{CdBase, Completeness, Dialect, analyze};
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::{HeuristicEngine, PatternType};
use mw_core::types::{HeuristicVerdict, ToolCall};
use mw_core::wrapper_tools::all_command_tokens;

const RULE: &str = "mw_hop_marker";
const MARKER: &str = "mw-hop-marker";

/// The spellings in front of a program, `@` standing for it. Each one runs
/// the program in zsh.
const FRONTS: &[&str] = &[
    "noglob @",
    "nocorrect @",
    "- @",
    "nocorrect noglob @",
    "noglob nocorrect @",
    "- nocorrect @",
    "exec noglob @",
    "command noglob @",
    "noglob command @",
    "noglob env @",
    "noglob builtin @",
    // zsh matches the unquoted text (review #17728).
    r"\noglob @",
    r"n\oglob @",
    "'noglob' @",
    "\"noglob\" @",
    "no''glob @",
    "noglo\"b\" @",
    "repeat 3 @",
    "repeat $n @",
    "repeat $((2)) @",
    "repeat 3 do @; done",
    "repeat 3 { @; }",
    "noglob repeat 3 @",
    "repeat 3 noglob @",
];

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "precommand-hop".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    }
}

fn marker_engine() -> HeuristicEngine {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristic_patterns.push(serde_json::json!({
        "name": RULE,
        "pattern_type": {"ArgRegex": {"cmd": "rmdir", "regex": MARKER}},
        "risk_level": "high",
        "description": "Inert test marker for the precommand hops.",
        "enabled": "block",
        "allowed_dirs": null
    }));
    HeuristicEngine::from_config(&config)
}

fn marked(engine: &HeuristicEngine, command: &str) -> bool {
    matches!(engine.evaluate(&call(command)),
        HeuristicVerdict::Block(reason) if reason.starts_with(RULE))
}

fn walker_programs(command: &str) -> Vec<String> {
    analyze(Dialect::PosixShell, command)
        .executions
        .into_iter()
        .map(|execution| execution.program.normalized)
        .collect()
}

#[test]
fn a_program_rule_sees_its_program_behind_every_precommand_spelling() {
    let engine = marker_engine();
    let program = format!("rmdir {MARKER}");
    assert!(marked(&engine, &program), "the plain control");
    let mut misses = Vec::new();
    for front in FRONTS {
        let command = front.replace('@', &program);
        if !marked(&engine, &command) {
            misses.push(command);
        }
    }
    assert!(misses.is_empty(), "missed behind: {misses:#?}");
    // review #17610: zsh evaluates `repeat`'s count, so a substitution in it
    // runs; the `do` body is a list; `time -p` keeps its program.
    for command in [
        format!("repeat $({program}) true"),
        format!("repeat $(( $({program}) )) true"),
        format!("repeat 1 do true; {program}; done"),
        format!("repeat 1 do\ntrue\n{program}\ndone"),
        format!("time -p {program}"),
        // A quoted count's substitution is read too: zsh's arithmetic may
        // expand an `a[$(…)]` subscript (fail-safe, in the token reader).
        format!("repeat 'a[$({program})]' true"),
        // zsh takes separators before the `do` or `{` (review F2).
        format!("repeat 3; do {program}; done"),
        format!("repeat 3\ndo {program}\ndone"),
        format!("repeat 3; {{ {program}; }}"),
    ] {
        assert!(marked(&engine, &command), "{command:?}");
    }
    // Words that don't run the program stay unmatched.
    for command in [
        format!("echo rmdir {MARKER}"),
        format!("noglob echo rmdir {MARKER}"),
        format!("command -v rmdir {MARKER}"),
    ] {
        assert!(!marked(&engine, &command), "{command}");
    }
}

/// Every program word a built-in rule names, behind every spelling, reaches
/// both readers. The operand is `--help`, so no line here does anything.
#[test]
fn every_builtin_program_word_reaches_both_readers_behind_each_spelling() {
    let mut words: Vec<String> = Vec::new();
    for pattern in &HeuristicEngine::new().builtin_patterns {
        let names: Vec<&str> = match &pattern.pattern_type {
            PatternType::ArgRegex { cmd, .. } | PatternType::ArgCombinations { cmd, .. } => {
                vec![cmd.as_str()]
            }
            PatternType::CommandsArgRegex { cmds, .. } => cmds.iter().map(String::as_str).collect(),
            PatternType::CommandMatch(commands) => commands.iter().map(String::as_str).collect(),
            PatternType::CommandMatchOrArgRegex { commands, cmd, .. } => commands
                .iter()
                .map(String::as_str)
                .chain([cmd.as_str()])
                .collect(),
            _ => Vec::new(),
        };
        for name in names {
            let first = name.split_whitespace().next().unwrap_or("");
            let plain = !first.is_empty()
                && first
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
                && !first.starts_with('-');
            if plain && !words.iter().any(|word| word == first) {
                words.push(first.to_string());
            }
        }
    }
    assert!(words.len() > 20, "built-in program words: {}", words.len());
    let token_reader = |command: &str, word: &str| {
        all_command_tokens(command)
            .iter()
            .any(|token| token == word)
    };
    let walker =
        |command: &str, word: &str| walker_programs(command).iter().any(|name| name == word);
    let mut misses = Vec::new();
    let mut checked = 0;
    let mut bare_unseen = Vec::new();
    for word in &words {
        let program = format!("{word} --help");
        for (reader, sees) in [
            ("tokens", &token_reader as &dyn Fn(&str, &str) -> bool),
            ("walker", &walker),
        ] {
            // A word a reader doesn't see even bare is not a hop question.
            if !sees(&program, word) {
                bare_unseen.push(format!("{reader}: {word}"));
                continue;
            }
            for front in FRONTS {
                let command = front.replace('@', &program);
                checked += 1;
                if !sees(&command, word) {
                    misses.push(format!("{reader}: {command}"));
                }
            }
        }
    }
    println!(
        "built-in program words: {}; checked {checked}; unseen bare: {bare_unseen:?}",
        words.len()
    );
    assert!(misses.is_empty(), "{} misses: {misses:#?}", misses.len());
    // Pinned (review F6): only the two tool names, which are no shell
    // program, go unseen bare; a reader losing a word fails here.
    assert_eq!(bare_unseen, ["walker: SendMessage", "walker: WebFetch"]);
}

/// Each reader on its own (the engine's union would hide one reader's miss)
/// sees a program run from `repeat`'s count word or from inside its `do`
/// body (review #17610).
#[test]
fn each_reader_sees_programs_in_repeat_counts_and_bodies() {
    let program = format!("rmdir {MARKER}");
    let mut misses = Vec::new();
    for command in [
        format!("repeat $({program}) true"),
        format!("repeat \"$({program})\" true"),
        format!("repeat `{program}` true"),
        format!("repeat $(( $({program}) )) true"),
        format!("repeat 1 do true; {program}; done"),
        format!("repeat 1 do\ntrue\n{program}\ndone"),
        format!("repeat 2 {{ true; {program}; }}"),
        // A precommand word's own options are looked through.
        format!("command -p {program}"),
    ] {
        if !all_command_tokens(&command)
            .iter()
            .any(|token| token == "rmdir")
        {
            misses.push(format!("tokens: {command:?}"));
        }
        if !walker_programs(&command).iter().any(|name| name == "rmdir") {
            misses.push(format!("walker: {command:?}"));
        }
    }
    assert!(misses.is_empty(), "{misses:#?}");
    // Review F2: zsh takes separators before the `do` (`repeat 3; do x;
    // done`). The parser ends `repeat 3` at the separator, so the walker
    // reads the stray `do` as a program; it may miss the program only with
    // incomplete facts (the bare `repeat 3`), and the token reader sees it.
    for command in [
        format!("repeat 3; do {program}; done"),
        format!("repeat 3\ndo {program}\ndone"),
        format!("repeat 3; {{ {program}; }}"),
    ] {
        assert!(
            all_command_tokens(&command)
                .iter()
                .any(|token| token == "rmdir"),
            "tokens: {command:?}"
        );
        let facts = analyze(Dialect::PosixShell, &command);
        let walker = facts
            .executions
            .iter()
            .any(|execution| execution.program.normalized == "rmdir");
        assert!(
            walker || !matches!(facts.completeness, Completeness::Complete),
            "walker: {command:?}"
        );
    }
}

/// Review F5: `-v` or `-V` in any option word of `command` only prints, so
/// the token reader reads no program after it.
#[test]
fn the_token_reader_reads_no_program_after_command_v() {
    for command in [
        format!("command -v rmdir {MARKER}"),
        format!("command -pv rmdir {MARKER}"),
        format!("command -Vp rmdir {MARKER}"),
        format!("command -p -v rmdir {MARKER}"),
    ] {
        assert!(
            !all_command_tokens(&command)
                .iter()
                .any(|token| token == "rmdir"),
            "{command:?}"
        );
    }
}

/// The token reader reads a substitution anywhere in a `repeat` count, a
/// quoted or nested one included, where its own word rule (a word ending in
/// `)`) would miss it (review #17610).
#[test]
fn the_token_reader_reads_every_substitution_in_a_repeat_count() {
    for command in [
        format!("repeat 'a[$(rmdir {MARKER})]' true"),
        format!("repeat $(( a[$(rmdir {MARKER})] )) true"),
        format!("repeat \"a[`rmdir {MARKER}`]\" true"),
    ] {
        assert!(
            all_command_tokens(&command)
                .iter()
                .any(|token| token == "rmdir"),
            "{command:?}"
        );
    }
}

/// A `repeat` with no program after its count isn't modelled: the facts are
/// incomplete, never "runs nothing" (review #17610).
#[test]
fn a_repeat_without_a_program_is_incomplete() {
    for command in ["repeat 3", "repeat 1 do", "repeat 1 {"] {
        let facts = analyze(Dialect::PosixShell, command);
        assert!(
            !matches!(facts.completeness, Completeness::Complete),
            "{command:?}: {:?}",
            facts.completeness
        );
    }
}

/// The chmod rule's own shapes keep their bare verdict behind each front,
/// `exec`, `command` and `builtin` included, with a literal mode and with
/// one set before (its literal scope; review #17610).
#[test]
fn the_chmod_rule_keeps_its_bare_verdict_behind_each_front() {
    let engine = HeuristicEngine::new();
    let summary = |command: &str| match engine.evaluate(&call(command)) {
        HeuristicVerdict::Allow => "Allow".to_string(),
        HeuristicVerdict::Block(reason) => {
            format!("Block {}", reason.split([' ', '[']).next().unwrap_or(""))
        }
        HeuristicVerdict::Flag(reason) => {
            format!("Flag {}", reason.split([' ', '[']).next().unwrap_or(""))
        }
    };
    let fronts: Vec<&str> = FRONTS
        .iter()
        .copied()
        .chain(["exec @", "command @", "builtin @"])
        .collect();
    let mut misses = Vec::new();
    for (before, program) in [
        ("", "chmod 4755 x"),
        ("", "chmod u+s x"),
        ("M=4755; ", "chmod $M x"),
    ] {
        let bare = summary(&format!("{before}{program}"));
        assert_ne!(
            bare, "Allow",
            "{before}{program}: the bare shape must be caught"
        );
        for front in &fronts {
            let command = format!("{before}{}", front.replace('@', program));
            let got = summary(&command);
            if got != bare {
                misses.push(format!("{command:?}: {got} (bare {bare})"));
            }
        }
    }
    assert!(misses.is_empty(), "{misses:#?}");
}

/// Review F1: the chmod rule's literal scope ends at a `repeat` that may set
/// a bound name: through its count, which zsh evaluates as arithmetic
/// (`repeat P++`, `repeat $n`), or through the command it runs, also after
/// `do` (`repeat 3 do zparseopts v=P; done`). A plain number count keeps it.
///
/// The carrier is `fp_ba363f3a`'s row f: `#2802` matches the whole-text
/// regex and is cleared only while the scope proves `$P`. Probes 4-9
/// (2026-11-16): an unknown operand alone Allows and a set-id literal in a
/// plain word Blocks whatever the scope does, so neither shows its state; a
/// brace body's stray `}` leaves the facts Partial, which Blocks either way.
#[test]
fn the_chmod_scope_ends_at_a_repeat_that_may_set_its_name() {
    let engine = HeuristicEngine::new();
    let suid = |command: &str| {
        matches!(engine.evaluate(&call(command)), HeuristicVerdict::Block(reason)
            if reason.split([' ', '[']).next() == Some("chmod_suid"))
    };
    let carrier = |before: &str| {
        format!(
            "P=/var/tmp/mwfp; echo \"see #2802\"; S=abc; {before}chmod 700 $P/x && bash -n $P/x"
        )
    };
    assert!(
        !suid(&carrier("")),
        "the carrier is clear while the scope holds"
    );
    assert!(
        suid(&carrier("eval true; ")),
        "the eval control ends the scope"
    );
    for before in [
        "repeat P++ true; ",
        "repeat $n true; ",
        "repeat x true; ",
        "repeat 1 read P; ",
        "repeat 3 zparseopts v=P; ",
        "repeat 3 do zparseopts v=P; done; ",
        "repeat P++ do true; done; ",
    ] {
        assert!(suid(&carrier(before)), "{before:?}");
    }
    assert!(
        suid(&format!("n=P++; {}", carrier("repeat $n true; "))),
        "a bound count"
    );
    for before in [
        "repeat 3 true; ",
        "true P++; ",
        "noglob true; ",
        "repeat 3 do true; done; ",
    ] {
        assert!(!suid(&carrier(before)), "{before:?}");
    }
}

/// A `cd` behind a precommand word leaves the later folder unknown (F's
/// modifier rule): never proved, since `repeat 0` runs it no times and
/// `noglob env cd` runs an outside `cd` that moves nothing, and never a
/// false start.
#[test]
fn a_cd_behind_a_precommand_word_proves_no_folder() {
    let fronts: Vec<&str> = FRONTS.iter().copied().chain(["repeat 0 @"]).collect();
    // A `cd`, and text a modifier runs in this shell, which the walker reads
    // now that the modifiers are hops (`eval`, `.`).
    for inner in [
        "cd /fixture/x",
        "eval 'cd /fixture/x'",
        ". ./fixture-env.sh",
        // zsh runs these texts in this shell (Fix F, measured in zsh 5.9).
        "emulate sh -c 'cd /fixture/x'",
        "emulate -L sh -c 'cd /fixture/x'",
        "trap 'cd /fixture/x' DEBUG",
    ] {
        for front in &fronts {
            let command = format!("{} && cat f", front.replace('@', inner));
            let facts = analyze(Dialect::PosixShell, &command);
            let complete = matches!(facts.completeness, Completeness::Complete);
            let base = facts
                .executions
                .into_iter()
                .rfind(|execution| execution.program.normalized == "cat")
                .map(|execution| execution.cd_base);
            // `env` runs an outside program, and zsh's `emulate` and `trap`
            // are builtins with none: nothing moves this shell, so the start
            // folder is right there (as on base). Fix F's `cd` rule still
            // loses the folder behind it.
            let outside_builtin = front.contains("env ")
                && (inner.starts_with("emulate") || inner.starts_with("trap"));
            // `cat` must be found, or the facts must say they are incomplete
            // (review F6: a missing execution passed; a stray `}` before
            // `&&` stops the parse, and the engine flags it).
            assert!(
                base == Some(CdBase::Unknown)
                    || outside_builtin && base == Some(CdBase::Start)
                    || base.is_none() && !complete,
                "{command}: {base:?}"
            );
            // Nor is it a plain cd-only command.
            let command = format!("{}; cat f", front.replace('@', inner));
            let targets = analyze(Dialect::PosixShell, &command).only_cd_targets;
            assert_eq!(targets, None, "{command}");
        }
    }
    // Review F3: a `cd` inside a `repeat` body that is not its first word
    // runs zero times after `repeat 0`, so what follows the body's `done` or
    // `}` has no known folder and no cd-only list.
    for body in [
        "repeat 0 { cd /fixture/x; }",
        "repeat 0 do cd /fixture/x; done",
        "repeat 0 do true; cd /fixture/x; done",
        "repeat 0; do true; cd /fixture/x; done",
        "repeat 0 {\ntrue\ncd /fixture/x\n}",
    ] {
        let command = format!("{body}; cat f");
        let facts = analyze(Dialect::PosixShell, &command);
        let complete = matches!(facts.completeness, Completeness::Complete);
        let base = facts
            .executions
            .into_iter()
            .rfind(|execution| execution.program.normalized == "cat")
            .map(|execution| execution.cd_base);
        // A stray `}` is malformed to the parser: then `cat` may be missing,
        // with incomplete facts (the engine flags them).
        assert!(
            base == Some(CdBase::Unknown) || base.is_none() && !complete,
            "{command:?}: {base:?}"
        );
        let targets = analyze(Dialect::PosixShell, &command).only_cd_targets;
        assert_eq!(targets, None, "{command:?}");
    }
    // Inside a `repeat … do` body, the command after `do` runs in this shell
    // first: `emulate sh -c 'cd X'` moves it, so what follows in the body
    // has no known folder (never the start folder).
    for command in [
        "repeat 3 do emulate sh -c 'cd /fixture/x' && cat f; done",
        "repeat 3 { emulate sh -c 'cd /fixture/x' && cat f; }",
    ] {
        let base = analyze(Dialect::PosixShell, command)
            .executions
            .into_iter()
            .find(|execution| execution.program.normalized == "cat")
            .map(|execution| execution.cd_base);
        assert_eq!(base, Some(CdBase::Unknown), "{command:?}");
    }
    // With no modifier nothing changes (review #17730): a plain `cd` still
    // proves the folder of what follows it.
    let base = analyze(Dialect::PosixShell, "cd /fixture/p && cat y")
        .executions
        .into_iter()
        .rfind(|execution| execution.program.normalized == "cat")
        .map(|execution| execution.cd_base);
    assert_eq!(base, Some(CdBase::Proved("/fixture/p".into())));
    // Fix F's `-` loses the folder whatever follows it, a program that runs
    // nothing included.
    for command in [
        "cd /fixture/p && - ls && cat y",
        "cd /fixture/p && - sudoedit x && cat y",
    ] {
        let base = analyze(Dialect::PosixShell, command)
            .executions
            .into_iter()
            .rfind(|execution| execution.program.normalized == "cat")
            .map(|execution| execution.cd_base);
        assert_eq!(base, Some(CdBase::Unknown), "{command}");
    }
}

/// Review 2 (finding 1): the parser reads `repeat N do …; done` as plain
/// commands, but the body runs again. As for a parsed loop (D-10), a body
/// that moves the folder proves none inside it, before the `cd` too (its
/// later rounds run elsewhere); a body that does not move keeps its proof.
#[test]
fn a_repeat_body_that_moves_the_folder_proves_none_inside_it() {
    let rmdir_bases = |command: &str| -> Vec<CdBase> {
        analyze(Dialect::PosixShell, command)
            .executions
            .into_iter()
            .filter(|execution| execution.program.normalized == "rmdir")
            .map(|execution| execution.cd_base)
            .collect()
    };
    for command in [
        "cd /fixture/a && repeat 2 do rmdir x; cd ../..; done",
        "repeat 2 do true; cd sub; rmdir y; done",
        "cd /fixture/a && noglob repeat 2 do rmdir x; cd ..; done",
        "cd /fixture/a; repeat 2 do rmdir x; pushd /fixture/b; done",
        // Re-check: nested bodies pair with their own `done`s (from the
        // start folder, the inner body ends unmoved, so only the outer
        // entry catches the `cd`).
        "cd /fixture/a && repeat 2 do repeat 1 do rmdir x; done; cd ..; done",
        "repeat 2 do repeat 1 do rmdir x; done; cd sub; done",
    ] {
        let bases = rmdir_bases(command);
        assert!(
            !bases.is_empty() && bases.iter().all(|base| *base == CdBase::Unknown),
            "{command:?}: {bases:?}"
        );
    }
    // Re-check: a wrapper hop in the body (its execution comes before the
    // program's) has no known folder either.
    let command = "cd /fixture/a && repeat 2 do env rmdir x; cd ..; done";
    let env_bases: Vec<CdBase> = analyze(Dialect::PosixShell, command)
        .executions
        .into_iter()
        .filter(|execution| execution.program.normalized == "env")
        .map(|execution| execution.cd_base)
        .collect();
    assert!(
        !env_bases.is_empty() && env_bases.iter().all(|base| *base == CdBase::Unknown),
        "{command:?}: {env_bases:?}"
    );
    // What ran before the body keeps its folder. A stated limit: a body
    // that does not move may still err to `Unknown` (after `cd X &&`, the
    // and-or list the parser ends at the body's first `;` reads as a move).
    let bases: Vec<CdBase> = analyze(
        Dialect::PosixShell,
        "cd /fixture/a && cat w; repeat 2 do rmdir x; cd ..; done",
    )
    .executions
    .into_iter()
    .filter(|execution| execution.program.normalized == "cat")
    .map(|execution| execution.cd_base)
    .collect();
    assert!(
        matches!(bases.as_slice(), [CdBase::Proved(_)]),
        "what ran before the body keeps its folder: {bases:?}"
    );
}
