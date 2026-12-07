//! Flat-equivalent matching from command facts (shared-command-parser D8,
//! T5.5) and the out-of-band incomplete-analysis flag (D7, T5.6).
//!
//! Marker rules use the harmless placeholders `mwmarkercmd`/`mwmarkertwo`;
//! network inputs are loopback only. Output names corpus inputs by id only.

mod common;

use mw_core::command_facts::{Dialect, FactsCache, heuristic_input};
use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator, Pattern, PatternType};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "facts-union".into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    }
}

fn block(reason: &str) -> HeuristicVerdict {
    HeuristicVerdict::Block(reason.into())
}

fn flag(reason: &str) -> HeuristicVerdict {
    HeuristicVerdict::Flag(reason.into())
}

fn pattern(name: &str, pattern_type: PatternType, enabled: &str) -> Pattern {
    Pattern {
        name: name.into(),
        pattern_type,
        risk_level: "high".into(),
        description: "harmless test marker".into(),
        enabled: enabled.into(),
        allowed_dirs: None,
    }
}

fn marker(enabled: &str) -> Pattern {
    pattern(
        "mw_marker",
        PatternType::CommandMatch(vec!["mwmarkercmd".into()]),
        enabled,
    )
}

/// An engine with extra patterns and pattern tiers, built the way the
/// proxy builds it.
fn engine(patterns: Vec<Pattern>, tiers: &[(&str, PatternTier)]) -> HeuristicEngine {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristic_patterns = patterns
        .iter()
        .map(|pattern| serde_json::to_value(pattern).expect("pattern serializes"))
        .collect();
    for (name, tier) in tiers {
        config
            .heuristics
            .pattern_tiers
            .insert((*name).to_string(), *tier);
    }
    HeuristicEngine::from_config(&config)
}

// ---- Cache isolation ---------------------------------------------------

fn corpus() -> Vec<common::CorpusEntry> {
    let mut sources: Vec<&'static str> = common::FROZEN_SOURCES.to_vec();
    sources.push(common::SRC_BENIGN_COMPOUND);
    common::load(&sources)
}

/// Facts are a pure function of (dialect, text): an input's verdict does
/// not depend on what else its cache holds. Each input is evaluated with a
/// fresh cache, with a cache that already holds the other inputs' facts,
/// and with a pipeline-style cache whose raw key was populated first.
///
/// "Pre-warmed by every other input" is realised as two passes over one
/// cache each: forward, so each input meets every earlier input's facts,
/// and backward, so it meets every later one's. A sentinel analysed after
/// each pass proves no cap was reached.
#[test]
fn verdicts_do_not_depend_on_the_facts_cache() {
    let engine = HeuristicEngine::new();
    let entries = corpus();
    let fresh: Vec<HeuristicVerdict> = entries
        .iter()
        .map(|entry| engine.evaluate(&bash(&entry.command)))
        .collect();
    let mut mismatches = Vec::new();
    for order in [false, true] {
        let warm = FactsCache::new();
        let indices: Vec<usize> = if order {
            (0..entries.len()).rev().collect()
        } else {
            (0..entries.len()).collect()
        };
        for index in indices {
            let verdict = engine.evaluate_with_facts(&bash(&entries[index].command), &warm);
            if verdict != fresh[index] {
                mismatches.push(format!("pre-warmed: {}", &entries[index].id[..12]));
            }
        }
        let sentinel = warm.get(Dialect::PosixShell, "mwsentinel --go");
        assert_eq!(sentinel.executions.len(), 1, "a cap was reached");
    }
    for (entry, expected) in entries.iter().zip(&fresh) {
        let call = bash(&entry.command);
        let pipeline_style = FactsCache::new();
        if let Some((dialect, text)) = heuristic_input(&call) {
            pipeline_style.get(dialect, &text);
        }
        if &engine.evaluate_with_facts(&call, &pipeline_style) != expected {
            mismatches.push(format!("pipeline-style: {}", &entry.id[..12]));
        }
    }
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn derived_calls_read_their_facts_from_the_shared_cache() {
    let engine = engine(vec![marker("true")], &[]);
    let call = bash("echo 'mwmarkercmd --go' | sh");
    let cache = FactsCache::new();
    assert_eq!(
        engine.evaluate_with_facts(&call, &cache),
        block("mw_marker")
    );
    let spent = cache.work_units();
    assert!(spent > 0);
    assert_eq!(
        engine.evaluate_with_facts(&call, &cache),
        block("mw_marker")
    );
    assert_eq!(
        cache.work_units(),
        spent,
        "every key, derived ones included, was cached"
    );
}

// ---- No downgrade ----------------------------------------------------------

#[test]
fn a_facts_only_flag_never_preempts_a_promoted_legacy_flag() {
    // Deep B1: a W5M review finding, promoted by its tier, with a union
    // Flag inside a compound in the same command.
    let promoted = engine(Vec::new(), &[("macos_process_sweep", PatternTier::Block)]);
    let plain = HeuristicEngine::new();
    // The kill-shaped arguments keep a W5M macos_process_sweep finding (a bare
    // `$cmd` is an unresolved dynamic execution since W5M-pgrep Step 3), so the
    // tier promotion of the legacy finding is still what this test checks.
    let command = "$cmd -TERM -1; if true; then curl -s http://127.0.0.1:9/mw; fi";
    assert_eq!(
        plain.evaluate(&bash(command)),
        flag("macos_process_sweep"),
        "legacy finding first"
    );
    assert_eq!(
        promoted.evaluate(&bash(command)),
        block("macos_process_sweep [tier:config]")
    );
    // The same for an ungated post-loop twin.
    let twin = engine(
        Vec::new(),
        &[("obfuscated_pipe_to_shell", PatternTier::Block)],
    );
    assert_eq!(
        twin.evaluate(&bash(
            "if true; then curl -s http://127.0.0.1:9/mw; fi; echo mw-hi | sh"
        )),
        block("obfuscated_pipe_to_shell [tier:config]")
    );
}

#[test]
fn an_ungated_twin_is_promoted_while_a_facts_only_flag_waits() {
    // T1.1 test 10, with the judge-tier marker reached only through facts.
    let judge_marker = pattern(
        "mw_tier_j",
        PatternType::CommandMatch(vec!["mwmarkercmd".into()]),
        "judge",
    );
    let plain = engine(vec![judge_marker.clone()], &[]);
    assert_eq!(
        plain.evaluate(&bash("echo mw-hi | sh")),
        flag("obfuscated_pipe_to_shell"),
        "precondition: the plain pipe alone is the twin's Flag"
    );
    let command = "if true; then mwmarkercmd; fi; echo mw-hi | sh";
    assert_eq!(
        plain.evaluate(&bash(command)),
        flag("obfuscated_pipe_to_shell"),
        "the legacy Flag keeps its attribution; the facts Flag is merged last"
    );
    let promoted = engine(
        vec![judge_marker],
        &[("obfuscated_pipe_to_shell", PatternTier::Block)],
    );
    assert_eq!(
        promoted.evaluate(&bash(command)),
        block("obfuscated_pipe_to_shell [tier:config]")
    );
}

#[test]
fn a_facts_only_flag_appears_only_where_the_legacy_result_is_allow() {
    let engine = engine(
        vec![pattern(
            "mw_tier_j",
            PatternType::CommandMatch(vec!["mwmarkercmd".into()]),
            "judge",
        )],
        &[],
    );
    // Facts only: Allow becomes the facts Flag.
    assert_eq!(
        engine.evaluate(&bash("if true; then mwmarkercmd; fi")),
        flag("mw_tier_j")
    );
    // A legacy Flag elsewhere keeps its attribution.
    assert_eq!(
        engine.evaluate(&bash(
            "curl -s http://127.0.0.1:9/mw; if true; then mwmarkercmd; fi"
        )),
        flag("network_exfil")
    );
}

// ---- Tiers on facts-only matches -----------------------------------------

#[test]
fn tiers_apply_to_facts_only_matches() {
    let command = "if true; then mwmarkercmd; fi";
    assert_eq!(
        engine(vec![marker("true")], &[]).evaluate(&bash(command)),
        block("mw_marker")
    );
    assert_eq!(
        engine(vec![marker("true")], &[("mw_marker", PatternTier::Off)]).evaluate(&bash(command)),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        engine(vec![marker("true")], &[("mw_marker", PatternTier::Judge)]).evaluate(&bash(command)),
        flag("mw_marker [tier:config]")
    );
    assert_eq!(
        engine(vec![marker("judge")], &[("mw_marker", PatternTier::Block)])
            .evaluate(&bash(command)),
        block("mw_marker [tier:config]")
    );
}

// ---- Extended markers ------------------------------------------------------

#[test]
fn extended_markers_match_flat_equivalently() {
    let arg_regex = pattern(
        "mw_arg_regex",
        PatternType::ArgRegex {
            cmd: "mwmarkercmd".into(),
            regex: "--mw-danger".into(),
        },
        "true",
    );
    let commands_arg_regex = pattern(
        "mw_commands_arg_regex",
        PatternType::CommandsArgRegex {
            cmds: vec!["mwmarkertwo".into()],
            regex: "--mw-also".into(),
        },
        "true",
    );
    let combinations = pattern(
        "mw_combinations",
        PatternType::ArgCombinations {
            cmd: "mwmarkercmd".into(),
            args: vec!["--mw-a".into(), "--mw-b".into()],
        },
        "true",
    );
    let engine = engine(vec![arg_regex, commands_arg_regex, combinations], &[]);
    let verdict = |command: &str| engine.evaluate(&bash(command));

    assert_eq!(
        verdict("if true; then mwmarkercmd --mw-danger; fi"),
        block("mw_arg_regex")
    );
    assert_eq!(
        verdict("for x in a; do mwmarkertwo --mw-also; done"),
        block("mw_commands_arg_regex")
    );
    assert_eq!(
        verdict("while true; do mwmarkercmd --mw-a --mw-b; break; done"),
        block("mw_combinations")
    );
    // The regex text only in another branch's quoted data: no match.
    assert_eq!(
        verdict("if true; then mwmarkercmd --go; else echo '--mw-danger'; fi"),
        HeuristicVerdict::Allow
    );
    // Privilege wrapper inside a compound.
    assert_eq!(
        verdict("if true; then sudo mwmarkercmd --mw-danger; fi"),
        block("mw_arg_regex")
    );
    // A decoded printf producer piped into a shell matches on its decoded
    // scope text.
    assert_eq!(
        verdict("printf 'mwmarkercmd --mw-danger\\n' | sh"),
        block("mw_arg_regex")
    );
    // Network programs inside compounds (built-in NetworkDetect row).
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash(
            "until curl -s http://127.0.0.1:9/mw; do sleep 1; done"
        )),
        flag("network_exfil")
    );
}

#[test]
fn allowed_dirs_use_the_executions_literal_operands() {
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engine = engine(vec![scoped], &[]);
    let verdict = |command: &str| engine.evaluate(&bash(command));
    assert_eq!(
        verdict("for f in a; do mwmarkercmd /tmp/mw-x; done"),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        verdict("if true; then mwmarkercmd /tmp/mw-x; fi"),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        verdict("if true; then mwmarkercmd /etc/mw-x; fi"),
        block("mw_marker")
    );
    // No literal operand: the conservative match of today's fallback.
    assert_eq!(
        verdict("if true; then mwmarkercmd \"$MWF\"; fi"),
        block("mw_marker")
    );
}

#[test]
fn variants_keep_their_obfuscation_label_and_homoglyphs_add_nothing() {
    let engine = engine(vec![marker("true")], &[]);
    assert_eq!(
        engine.evaluate(&bash(r"if true; then \x6dwmarkercmd; fi")),
        block("mw_marker [obfuscated: escaped]")
    );
    // A homoglyph spelling: the normalized text is not what the shell runs.
    assert_eq!(
        engine.evaluate(&bash("if true; then mw\u{0430}rkercmd; fi")),
        HeuristicVerdict::Allow
    );
}

// ---- Where the union never applies -------------------------------------

#[test]
fn the_union_never_applies_to_prose_remote_or_non_wrapper_names() {
    let engine = engine(vec![marker("true")], &[]);
    assert_eq!(
        engine.evaluate_text("if true; then mwmarkercmd; fi"),
        HeuristicVerdict::Allow,
        "prose"
    );
    // A remote payload is not a local match: the verdict is that of the
    // `ssh` hop alone (a legacy network finding), never the marker.
    assert_eq!(
        engine.evaluate(&bash("ssh mwhost 'mwmarkercmd'")),
        engine.evaluate(&bash("ssh mwhost")),
        "remote payload"
    );
    assert_eq!(engine.evaluate(&bash("ssh mwhost")), flag("network_exfil"));
    let mcp = ToolCall {
        provider: "hook:x".into(),
        call_id: "facts-union".into(),
        name: "mcp__srv__bash".into(),
        arguments: serde_json::json!({ "command": "if true; then mwmarkercmd; fi" }),
        index: None,
    };
    assert_eq!(engine.evaluate(&mcp), HeuristicVerdict::Allow, "name gate");
    // The flat form is still a legacy match.
    assert_eq!(engine.evaluate(&bash("mwmarkercmd")), block("mw_marker"));
}

// ---- D8 fallback: a facts-only Block waits (plan rev 2.8) ---------------

fn second_marker(enabled: &str) -> Pattern {
    pattern(
        "mw_second",
        PatternType::CommandMatch(vec!["mwmarkertwo".into()]),
        enabled,
    )
}

#[test]
fn a_facts_only_block_is_a_fallback_behind_legacy_blocks() {
    // `mwmarkercmd` is reached only through facts; `mwmarkertwo` is a legacy
    // match later in the same evaluation.
    let both_block = engine(vec![marker("true"), second_marker("true")], &[]);
    let compound = "if true; then mwmarkercmd; fi; mwmarkertwo";
    assert_eq!(
        both_block.evaluate(&bash(compound)),
        block("mw_second"),
        "a later legacy Block keeps its own attribution"
    );
    // Alone, the facts-only Block is the verdict.
    assert_eq!(
        both_block.evaluate(&bash("if true; then mwmarkercmd; fi")),
        block("mw_marker")
    );
    // A facts-only Block still outranks a legacy Flag.
    let legacy_flag = engine(vec![marker("true"), second_marker("judge")], &[]);
    assert_eq!(legacy_flag.evaluate(&bash(compound)), block("mw_marker"));
    // A legacy Block found on a decoded variant keeps its D13 label
    // (`6d776d61726b657274776f` is hex for `mwmarkertwo`).
    assert_eq!(
        both_block.evaluate(&bash(
            "if true; then mwmarkercmd; fi; echo 6d776d61726b657274776f | xxd -r -p | sh"
        )),
        block("mw_second [obfuscated: hex]")
    );
}

// ---- T6.0: programs behind wrapper chains, argument commands and quotes ----

/// The marker-report lines T5.5 missed (`issues.md` 2026-10-06): wrapper
/// chains, an escaped name, a negated pipeline and a `find -exec` argument
/// command. Their text is loaded by line from the probe-input fixture.
const T60_MARKER_LINES: [u64; 7] = [4, 5, 6, 7, 12, 23, 26];

fn marker_text(line: u64) -> String {
    let inputs: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/shell_probe_inputs.json"))
            .expect("probe inputs parse");
    inputs["markers"]
        .as_array()
        .expect("markers")
        .iter()
        .find(|marker| marker["line"].as_u64() == Some(line))
        .and_then(|marker| marker["command"].as_str())
        .unwrap_or_else(|| panic!("marker line {line}"))
        .to_string()
}

fn is_marker_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("mw_marker"))
}

#[test]
fn programs_behind_wrappers_argument_commands_and_quotes_match_flat() {
    let engine = engine(vec![marker("true")], &[]);
    for line in T60_MARKER_LINES {
        let verdict = engine.evaluate(&bash(&marker_text(line)));
        assert!(is_marker_block(&verdict), "marker line {line}: {verdict:?}");
    }
}

#[test]
fn allowed_dirs_behind_wrappers_use_the_programs_own_operands() {
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engine = engine(vec![scoped], &[]);
    let operands = [
        ("literal under /tmp/", "/tmp/mw-x"),
        ("literal outside /tmp/", "/etc/mw-x"),
        ("bare parameter", "\"$MWF\""),
        ("/tmp/-prefixed parameter", "\"/tmp/$MWF\""),
        ("find placeholder", "{}"),
    ];
    for line in T60_MARKER_LINES {
        let text = marker_text(line);
        if let Some(prefix) = text.strip_suffix(" --go") {
            for (kind, operand) in operands {
                let wrapped = engine.evaluate(&bash(&format!("{prefix} {operand}")));
                let flat = engine.evaluate(&bash(&format!("mwmarkercmd {operand}")));
                assert_eq!(
                    is_marker_block(&wrapped),
                    is_marker_block(&flat),
                    "marker line {line}, {kind}: {wrapped:?} vs {flat:?}"
                );
            }
        } else {
            // The `find -exec` shape: the carried program's own operand is
            // `{}`, so it matches as the flat `mwmarkercmd {}` does.
            let wrapped = engine.evaluate(&bash(&text));
            let flat = engine.evaluate(&bash("mwmarkercmd {}"));
            assert!(is_marker_block(&flat), "flat find placeholder");
            assert_eq!(
                is_marker_block(&wrapped),
                is_marker_block(&flat),
                "marker line {line}: {wrapped:?} vs {flat:?}"
            );
        }
    }
    // Several executions of the program in one scope: any operand outside
    // an allowed directory matches.
    assert!(is_marker_block(&engine.evaluate(&bash(
        "nice -n 10 mwmarkercmd /tmp/mw-a; nice -n 10 mwmarkercmd /etc/mw-b"
    ))));
    // No operand at all: the conservative match.
    assert!(is_marker_block(
        &engine.evaluate(&bash("nice -n 10 mwmarkercmd"))
    ));
}

#[test]
fn a_decoded_wrapper_chain_keeps_its_encoding_label() {
    // `74696d656f75742035206d776d61726b6572636d64` is hex for a `timeout`
    // wrapper running `mwmarkercmd`.
    let engine = engine(vec![marker("true")], &[]);
    assert_eq!(
        engine.evaluate(&bash(
            "echo 74696d656f75742035206d776d61726b6572636d64 | xxd -r -p | sh"
        )),
        block("mw_marker [obfuscated: hex]")
    );
}

#[test]
fn the_second_check_never_removes_a_legacy_keyed_result() {
    // Legacy keys the row (the program is a legacy token), so only the
    // first check applies: its operands come from the legacy tokens, and
    // the verdicts are the T5.5 ones.
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engine = engine(vec![scoped], &[]);
    assert_eq!(
        engine.evaluate(&bash("if true; then mwmarkercmd /tmp/mw-x; fi")),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        engine.evaluate(&bash("if true; then mwmarkercmd /etc/mw-x; fi")),
        block("mw_marker")
    );
}

#[test]
fn path_context_arguments_keep_facts_only_verdicts() {
    // Wave F window 5: a facts-only scope keeps the path context the path
    // matchers read (top-level, nested and array values) and drops large
    // unrelated arguments, so the verdict is the same with or without a
    // large `description`.
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/".into()]);
    // A path-write rule reads the path context itself.
    let mut path_write = pattern("mw_path_write", PatternType::PathWrite, "true");
    path_write.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engines = [
        engine(vec![marker("true")], &[]),
        engine(vec![scoped], &[]),
        engine(vec![path_write], &[]),
        HeuristicEngine::new(),
    ];
    for key in ["directory", "dir", "path", "array", "nested"] {
        for command in [
            "nice -n 1 mwmarkercmd /tmp/mw-a",
            "nice -n 1 mwmarkercmd /etc/mw-a",
            "nice -n 1 touch /tmp/mw-a",
            "nice -n 1 touch /etc/mw-a",
        ] {
            for context in ["/tmp/mw-dir", "/etc/mw-dir"] {
                let call = |description: Option<String>| {
                    let mut arguments = match key {
                        "array" => serde_json::json!({ "command": command, "path": [context] }),
                        "nested" => serde_json::json!({
                            "command": command,
                            "options": { "file": context },
                        }),
                        _ => serde_json::json!({ "command": command, key: context }),
                    };
                    if let Some(description) = description {
                        arguments["description"] = serde_json::Value::String(description);
                    }
                    ToolCall {
                        provider: "openai".into(),
                        call_id: "facts-union".into(),
                        name: "bash".into(),
                        arguments,
                        index: None,
                    }
                };
                for engine in &engines {
                    assert_eq!(
                        engine.evaluate(&call(Some("x".repeat(50_000)))),
                        engine.evaluate(&call(None)),
                        "{key} {context}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_program_after_a_long_wrapper_chain_still_matches() {
    // Wave F (F2 re-check round 3): past `MAX_WRAPPER_HOPS` the hops are not
    // reported, but the program at the end of the chain still is, in the
    // raw text and in a normalizer variant (`${IFS}` spaces).
    let engine = engine(vec![marker("true")], &[]);
    let chain = format!("{}mwmarkercmd --go", "setsid ".repeat(40));
    assert_eq!(engine.evaluate(&bash(&chain)), block("mw_marker"));
    let ifs = format!("{}mwmarkercmd", "setsid${IFS}".repeat(33));
    let verdict = engine.evaluate(&bash(&ifs));
    assert!(
        matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("mw_marker")),
        "{verdict:?}"
    );
}

#[test]
fn every_program_of_a_long_wrapper_chain_stays_visible() {
    // Wave F (F2 re-check round 4): a chain that ends in a wrapper the rule
    // is keyed on, and a continuation after 31 hops, raw and with `${IFS}`.
    let keyed = engine(
        vec![pattern(
            "mw_keyed_wrapper",
            PatternType::CommandMatch(vec!["ionice".into()]),
            "true",
        )],
        &[],
    );
    for chain in [
        format!("{}ionice -c3 mwtool", "setsid ".repeat(40)),
        format!(
            "{}ionice${{IFS}}-c3${{IFS}}mwtool",
            "setsid${IFS}".repeat(40)
        ),
    ] {
        let verdict = keyed.evaluate(&bash(&chain));
        assert!(
            matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("mw_keyed_wrapper")),
            "{verdict:?}"
        );
    }
    let engine = engine(vec![marker("true")], &[]);
    for chain in [
        format!("{}find . -exec mwmarkercmd {{}} +", "setsid ".repeat(31)),
        format!("{}env -S 'mwmarkercmd --go'", "setsid ".repeat(31)),
        format!(
            "{}find${{IFS}}.${{IFS}}-exec${{IFS}}mwmarkercmd${{IFS}}{{}}${{IFS}}+",
            "setsid${IFS}".repeat(31)
        ),
        format!(
            "{}env${{IFS}}-S${{IFS}}mwmarkercmd",
            "setsid${IFS}".repeat(31)
        ),
    ] {
        let verdict = engine.evaluate(&bash(&chain));
        assert!(
            matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("mw_marker")),
            "{verdict:?}"
        );
    }
    // An argument rule keyed on a wrapper past the cap sees the pipeline.
    let arg_rule = engine_with_arg_rule();
    for chain in [
        format!("{}ionice -c3 mwtool --mw-danger", "setsid ".repeat(40)),
        format!(
            "{}ionice${{IFS}}-c3${{IFS}}mwtool${{IFS}}--mw-danger",
            "setsid${IFS}".repeat(40)
        ),
    ] {
        let verdict = arg_rule.evaluate(&bash(&chain));
        assert!(
            matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("mw_wrapper_arg")),
            "{verdict:?}"
        );
    }
}

fn engine_with_arg_rule() -> HeuristicEngine {
    engine(
        vec![pattern(
            "mw_wrapper_arg",
            PatternType::ArgRegex {
                cmd: "ionice".into(),
                regex: "--mw-danger".into(),
            },
            "true",
        )],
        &[],
    )
}

#[test]
fn a_benign_use_elsewhere_does_not_mask_a_hidden_execution() {
    // W5M window 6 (final blind review MAJOR 2): a legacy-visible use of a
    // program elsewhere in the call no longer hides its `find -exec` use.
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engine = engine(vec![scoped], &[]);
    assert_eq!(
        engine.evaluate(&bash(
            r"mwmarkercmd /tmp/mw-a; find /tmp -exec mwmarkercmd /etc/mw-x \;"
        )),
        block("mw_marker")
    );
    // Both operands inside the allowed directory: still allowed.
    assert_eq!(
        engine.evaluate(&bash(
            r"mwmarkercmd /tmp/mw-a; find /tmp -exec mwmarkercmd /tmp/mw-b \;"
        )),
        HeuristicVerdict::Allow
    );
    // Rev 3.0 (batch-6 review M1): a sibling stage of the same pipeline no
    // longer masks it either, in both stage orders; `&&` makes separate
    // pipelines.
    for command in [
        r"find /tmp -exec mwmarkercmd /etc/mw-x \; | mwmarkercmd /tmp/mw-a",
        r"mwmarkercmd /tmp/mw-a | find /tmp -exec mwmarkercmd /etc/mw-x \;",
        r"mwmarkercmd /tmp/mw-a && find /tmp -exec mwmarkercmd /etc/mw-x \;",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            block("mw_marker"),
            "{command}"
        );
    }
    assert_eq!(
        engine.evaluate(&bash(
            r"find /tmp -exec mwmarkercmd /tmp/mw-b \; | mwmarkercmd /tmp/mw-a"
        )),
        HeuristicVerdict::Allow
    );
}

#[test]
fn path_context_past_the_bound_fails_closed() {
    // Wave F window 5: past the scope bound the path context is neither
    // truncated nor partly kept; the call is flagged for incomplete analysis,
    // and a protected path still blocks through the raw evaluation.
    let mut path_write = pattern("mw_path_write", PatternType::PathWrite, "true");
    path_write.allowed_dirs = Some(vec!["/tmp/".into()]);
    let guarded = engine(vec![marker("true"), path_write], &[]);
    let plain = engine(vec![marker("true")], &[]);
    let call = |command: &str, paths: serde_json::Value| ToolCall {
        provider: "openai".into(),
        call_id: "facts-union".into(),
        name: "bash".into(),
        arguments: serde_json::json!({ "command": command, "path": paths }),
        index: None,
    };
    // 64 benign paths padding one protected path.
    let mut padded: Vec<String> = (0..64).map(|n| format!("/tmp/mw-pad-{n}")).collect();
    padded.push("/etc/mw-protected".into());
    let padded = serde_json::json!(padded);
    // One protected path longer than the whole bound.
    let long = serde_json::json!([format!("/etc/{}/mw-id_rsa", "d".repeat(5_000))]);
    for paths in [padded, long] {
        assert_eq!(
            guarded.evaluate(&call("nice -n 1 mwmarkertwo", paths.clone())),
            block("mw_path_write")
        );
        assert_eq!(
            plain.evaluate(&call("nice -n 1 mwmarkertwo", paths.clone())),
            flag(INCOMPLETE)
        );
        assert_eq!(
            plain.evaluate(&call("nice -n 1 mwmarkercmd", paths.clone())),
            block("mw_marker")
        );
    }
    // Within the bound nothing changes: no incomplete flag.
    let within = serde_json::json!(["/tmp/mw-a", "/tmp/mw-b"]);
    assert_eq!(
        plain.evaluate(&call("nice -n 1 mwmarkertwo", within)),
        HeuristicVerdict::Allow
    );
}

// ---- T5.6: command_analysis_incomplete ------------------------------------

const INCOMPLETE: &str = "command_analysis_incomplete";

/// A harmless command whose only problem is an unknown wrapper option.
const UNRESOLVED: &str = "timeout --mwbogus 5 mwtool run";

#[test]
fn an_unresolvable_construct_with_no_other_match_is_flagged_for_review() {
    let engine = HeuristicEngine::new();
    for command in [
        UNRESOLVED,
        // An unknown option on a transparent wrapper.
        "env --mwbogus mwtool run",
        // A command string the walker cannot read.
        "flock /tmp/mw-lock -c \"$MWX\"",
        // An unterminated compound.
        "if true; then mwtool run",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            flag(INCOMPLETE),
            "{command:?}"
        );
    }
    // Prose with the same text never gets it.
    assert_eq!(engine.evaluate_text(UNRESOLVED), HeuristicVerdict::Allow);
    // Nor a non-shell tool.
    let python = ToolCall {
        provider: "openai".into(),
        call_id: "facts-union".into(),
        name: "python3".into(),
        arguments: serde_json::json!({ "command": UNRESOLVED }),
        index: None,
    };
    assert_eq!(engine.evaluate(&python), HeuristicVerdict::Allow);
}

#[test]
fn the_incomplete_flag_is_a_last_resort() {
    let engine = engine(vec![marker("true")], &[]);
    // Another verdict wins.
    assert_eq!(
        engine.evaluate(&bash(
            "if true; then mwmarkercmd; fi; timeout --mwbogus 5 mwtool"
        )),
        block("mw_marker")
    );
    // The malformed-envelope Block keeps its reason (#010 fail-closed).
    let envelope = ToolCall {
        provider: "openai".into(),
        call_id: "facts-union".into(),
        name: "bash".into(),
        arguments: serde_json::json!({
            "_raw_arguments": "{\"command\": \"timeout --mwbogus",
            "_parse_error": "EOF while parsing"
        }),
        index: None,
    };
    assert_eq!(
        engine.evaluate(&envelope),
        block("malformed_tool_arguments")
    );
    // A legacy review reason for a dynamic command string keeps its name.
    assert_eq!(
        HeuristicEngine::new().evaluate(&bash("bash -c \"$MWX\"")),
        flag("macos_process_sweep")
    );
    // The wrapper-depth bound fires in band; only that reason is emitted.
    let deep = format!("{}mwtool", "rtk ".repeat(5));
    let verdict = HeuristicEngine::new().evaluate(&bash(&deep));
    assert_eq!(verdict, flag("wrapper_analysis_incomplete"));
}

#[test]
fn data_forms_derived_fragments_and_variants_never_raise_the_flag() {
    let engine = HeuristicEngine::new();
    for command in [
        "mwarr=(mw-a mw-b)",
        "[[ $MWV =~ mw-x ]]",
        "mwcount=$((mwcount + 1))",
        "let mwcount=1+2",
        "echo $((1 + 2))",
        // W5M reviewed this as a group until reviewer's `((` fix (2026-12-04).
        "(( mwcount += 1 ))",
        // A heredoc script whose lines are not complete on their own: the
        // derived line-by-line fragments are depth > 0 and never count.
        "bash <<'EOF'\nif true; then\n  echo mw-a\nfi\nEOF",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command:?}"
        );
    }
    // The legacy W5M analysis already reviews this one; the incomplete flag
    // never replaces that reason. A base64 variant that decodes to broken
    // shell: only raw facts count.
    let command = "echo ZWNobyAi | base64 -d";
    assert_eq!(
        engine.evaluate(&bash(command)),
        flag("macos_process_sweep"),
        "{command:?}"
    );
}

#[test]
fn the_incomplete_row_follows_tiers_enabled_and_the_no_judge_rule() {
    // off silences, block promotes.
    assert_eq!(
        engine(Vec::new(), &[(INCOMPLETE, PatternTier::Off)]).evaluate(&bash(UNRESOLVED)),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        engine(Vec::new(), &[(INCOMPLETE, PatternTier::Block)]).evaluate(&bash(UNRESOLVED)),
        block("command_analysis_incomplete [tier:config]")
    );
    // A same-name replacement with enabled "false" disables it.
    let disabled = pattern(
        INCOMPLETE,
        PatternType::CommandMatch(vec![
            mw_core::heuristic::COMMAND_ANALYSIS_INCOMPLETE_COMMAND.into(),
        ]),
        "false",
    );
    assert_eq!(
        engine(vec![disabled], &[]).evaluate(&bash(UNRESOLVED)),
        HeuristicVerdict::Allow
    );
    // A block tier also wins over another rule's Flag (R7a's worst vote,
    // rev 2.9); at the judge and off tiers that Flag stands.
    let flagger = pattern(
        "mw_flagger",
        PatternType::CommandMatch(vec!["mwmarkertwo".into()]),
        "judge",
    );
    let flagged = bash("if true; then mwmarkertwo; fi; timeout --mwbogus 5 mwtool");
    for (tier, expected) in [
        (None, flag("mw_flagger")),
        (Some(PatternTier::Judge), flag("mw_flagger")),
        (Some(PatternTier::Off), flag("mw_flagger")),
        (
            Some(PatternTier::Block),
            block("command_analysis_incomplete [tier:config]"),
        ),
    ] {
        let tiers: Vec<(&str, PatternTier)> = tier.map(|t| (INCOMPLETE, t)).into_iter().collect();
        assert_eq!(
            engine(vec![flagger.clone()], &tiers).evaluate(&flagged),
            expected,
            "{tier:?}"
        );
    }
    // A Block from another rule is never replaced.
    assert_eq!(
        engine(vec![marker("true")], &[(INCOMPLETE, PatternTier::Block)]).evaluate(&bash(
            "if true; then mwmarkercmd; fi; timeout --mwbogus 5 mwtool"
        )),
        block("mw_marker")
    );
    // U3(c): no judge configured and unjudged Flags denied or asked → off.
    use mw_core::config::heuristics::UnjudgedFlagAction;
    for (action, expected) in [
        (UnjudgedFlagAction::Deny, HeuristicVerdict::Allow),
        (UnjudgedFlagAction::Ask, HeuristicVerdict::Allow),
        (UnjudgedFlagAction::Allow, flag(INCOMPLETE)),
    ] {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action = action;
        assert_eq!(
            HeuristicEngine::from_config(&config).evaluate(&bash(UNRESOLVED)),
            expected,
            "heuristics_only with {action:?}"
        );
    }
}

#[test]
fn path_write_rows_see_a_path_behind_an_argument_command() {
    // Rev 3.0 (review 25 MAJOR 3): a `PathWrite` row is not keyed on a
    // program and reads absolute paths from the whole text, so a path
    // behind `find -exec` already matches as if written flat.
    let mut path_write = pattern("mw_path_write", PatternType::PathWrite, "true");
    path_write.allowed_dirs = Some(vec!["/tmp/".into()]);
    let engine = engine(vec![path_write], &[]);
    for command in [
        "mwmarkercmd /etc/mw-x",
        r"find /tmp/mw-a -exec mwmarkercmd /etc/mw-x \;",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            block("mw_path_write"),
            "{command}"
        );
    }
}

#[test]
fn every_listed_execution_checks_its_own_argv() {
    // Rev 3.0c (T8.1; Oracle r30 BLOCKER 1, r2): an `allowed_dirs` row
    // checks every local execution of its programs against that execution's
    // own argv, whatever the legacy tokens name. Legacy finding the program
    // does not mean legacy read its operands.
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/mw-a".into()]);
    let engine = engine(vec![scoped], &[]);
    for command in [
        // A quoted `|` is a legacy statement boundary, so legacy never reads
        // the operand after it.
        "mwmarkercmd /tmp/mw-a/x '|' /tmp/mw-outside",
        // Blocked at HEAD too: operandless under `command`, beside an
        // allowed use that stops legacy's empty-operand fallback.
        "command mwmarkercmd; mwmarkercmd /tmp/mw-a/x",
        // An operandless execution beside an allowed one, in both orders.
        "mwmarkercmd | mwmarkercmd /tmp/mw-a/x",
        "mwmarkercmd /tmp/mw-a/x | mwmarkercmd",
        // A substitution running the program inside the `find` stage.
        r#"find /tmp/mw-a -name "$(mwmarkercmd /tmp/mw-a)" -exec mwmarkercmd /etc/mw-x \;"#,
        // A negated pipeline.
        r"! find /tmp/mw-a -exec mwmarkercmd /etc/mw-x \; | mwmarkercmd /tmp/mw-a/y",
        // The operand rule (T8.7 MINOR 2), on an execution only the facts
        // see, beside an allowed sibling that stops legacy's fallback: a
        // word after `--` is an operand even when it starts with `-`.
        r"find /tmp/mw-a -exec mwmarkercmd /tmp/mw-a/y -- -mw-outside \; | mwmarkercmd /tmp/mw-a/x",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            block("mw_marker"),
            "{command}"
        );
    }
    for command in [
        // Every operand inside the allowed directory.
        "mwmarkercmd /tmp/mw-a/x | mwmarkercmd /tmp/mw-a/y",
        r"find /tmp/mw-a -exec mwmarkercmd /tmp/mw-a/z \; | mwmarkercmd /tmp/mw-a/y",
        // Options before `--` are skipped, also after the first operand.
        r"find /tmp/mw-a -exec mwmarkercmd -q /tmp/mw-a/y -v \; | mwmarkercmd /tmp/mw-a/x",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

#[test]
fn a_shell_named_by_full_path_checks_its_own_argv() {
    // Rev 3.0c (T8.1): `all_command_tokens` keeps the full path of a
    // `<shell> -c` program, so the legacy row check (whole-entry comparison)
    // never runs for it; the facts execution's own argv still does.
    let mut shell_row = pattern(
        "mw_shell_row",
        PatternType::CommandMatch(vec!["sh".into()]),
        "true",
    );
    shell_row.allowed_dirs = Some(vec!["/tmp/mw-a".into()]);
    let engine = engine(vec![shell_row], &[]);
    for command in ["sh -c mwmarkertwo", "/bin/sh -c mwmarkertwo"] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            block("mw_shell_row"),
            "{command}"
        );
    }
}

#[test]
fn the_own_argv_check_adds_no_scope_for_rows_without_a_program() {
    // Oracle r2 BLOCKER 1(c): the own-argv check creates no facts-only
    // scope, so a `PathWrite` row sees exactly what it saw before.
    let mut path_write = pattern("mw_path_write", PatternType::PathWrite, "true");
    path_write.allowed_dirs = Some(vec!["/tmp/mw-a".into()]);
    let mut scoped = marker("true");
    scoped.allowed_dirs = Some(vec!["/tmp/mw-a".into()]);
    let engine = engine(vec![path_write, scoped], &[]);
    for command in [
        "cd /tmp/mw-a && mwmarkertwo",
        // A listed program's execution makes the own-argv check run.
        "cd /tmp/mw-a && mwmarkercmd /tmp/mw-a/x",
    ] {
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

#[test]
fn the_incomplete_block_override_of_a_flag_is_configurable() {
    // Rev 3.0, T8.2: `heuristics.incomplete_block_overrides_flag`. `true`
    // (the default) lets a block-tiered incomplete vote replace another
    // rule's Flag; `false` keeps the Flag. An otherwise allowed call is
    // decided by the vote either way.
    let flagger = pattern(
        "mw_flagger",
        PatternType::CommandMatch(vec!["mwmarkertwo".into()]),
        "judge",
    );
    let build = |overrides: bool| {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristic_patterns = vec![serde_json::to_value(&flagger).expect("row serializes")];
        config
            .heuristics
            .pattern_tiers
            .insert(INCOMPLETE.into(), PatternTier::Block);
        config.heuristics.incomplete_block_overrides_flag = overrides;
        HeuristicEngine::from_config(&config)
    };
    let flagged = bash("if true; then mwmarkertwo; fi; timeout --mwbogus 5 mwtool");
    assert_eq!(
        build(true).evaluate(&flagged),
        block("command_analysis_incomplete [tier:config]")
    );
    assert_eq!(build(false).evaluate(&flagged), flag("mw_flagger"));
    for overrides in [true, false] {
        assert_eq!(
            build(overrides).evaluate(&bash(UNRESOLVED)),
            block("command_analysis_incomplete [tier:config]"),
            "{overrides}"
        );
    }
}
