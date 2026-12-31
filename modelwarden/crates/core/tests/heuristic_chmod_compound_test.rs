//! chmod-compound (2026-10-11, live audit event c076085c): the live hook
//! blocked a long compound Bash command as `chmod_symbolic_suid` although
//! its only `chmod` was `chmod +x $DIR/launch.sh`.
//!
//! The command facts are complete for that shape: the heredocs, the `"""`
//! strings and the compound splitting are not involved. The trigger is a
//! `chmod` operand that holds an expansion. `chmod_mode_words` treats every
//! non-plain word before `--` as a possible option (`$X` could become
//! `-s,+4755`), so the mode words are not known exactly and the built-in rows
//! fall back to their whole-text match, which reads another program's `-s`
//! (`du -s`, `unittest discover -s`).
//!
//! Lead decision (option d, literal-scoped fallback): when the only unknown
//! words are operands `$NAME` / `${NAME}` (plus a plain `/…` suffix) and
//! every NAME has exactly one standalone literal assignment earlier in the
//! same command, the rows read chmod's own words and those literal values
//! instead of the whole text. Anything the W5M Step C rules cannot prove
//! (an unassigned variable, a setter such as `read`, control flow, a
//! substitution, a glob or `{}`) keeps today's whole-text match (amended
//! 2026-10-13 by the scope relaxations R1-R4 in
//! `heuristic_chmod_scope_relax_test`: a glob after a literal `$NAME/` and a
//! substitution in another assignment are now read), so every
//! `heuristic_chmod_scope_test` pin is unchanged, and prose keeps its
//! whole-text semantics.
//!
//! Every command is inert data with marker paths; nothing is executed.

use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::{HeuristicEngine, HeuristicEvaluator};
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "chmod-compound".into(),
        name: name.into(),
        arguments: serde_json::json!({ key: command }),
        index: None,
    }
}

fn label(verdict: &HeuristicVerdict) -> String {
    match verdict {
        HeuristicVerdict::Allow => "allow".to_string(),
        HeuristicVerdict::Flag(reason) => format!("flag:{reason}"),
        HeuristicVerdict::Block(reason) => format!("block:{reason}"),
    }
}

fn is_chmod_verdict(verdict: &HeuristicVerdict) -> bool {
    matches!(
        verdict,
        HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
            if reason.starts_with("chmod_")
    )
}

/// `HeuristicEngine::new()` and the engine built from the default config.
fn engines() -> [(&'static str, HeuristicEngine); 2] {
    [
        ("new", HeuristicEngine::new()),
        (
            "from_config",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
    ]
}

/// The shell columns the hooks use (Claude Code `Bash`, Codex
/// `exec_command`), and optionally assistant prose.
fn columns(
    engine: &HeuristicEngine,
    command: &str,
    prose: bool,
) -> Vec<(&'static str, HeuristicVerdict)> {
    let mut verdicts = vec![
        ("bash", engine.evaluate(&call("Bash", "command", command))),
        (
            "exec_command",
            engine.evaluate(&call("exec_command", "cmd", command)),
        ),
    ];
    if prose {
        verdicts.push(("prose", engine.evaluate_text(command)));
    }
    verdicts
}

fn short(command: &str) -> String {
    command.chars().take(90).collect()
}

/// The structure of the live report, synthesized: a quoted python heredoc
/// with `"""` strings, unittest with `-s`, `git diff`, `mv -n`, an unquoted
/// `cat > … <<EOF` heredoc with `--stall-min` and `-st`, then one `chmod`.
/// `{assign}` is where the directory variable is (or is not) assigned and
/// `{chmod}` is the `chmod` under test. Both Python runs are `-I`: the
/// command copies and rewrites `.py` files, and a Python run that has the
/// current folder on its path would import them, which `python_local_module`
/// sends to the Judge; `-I` keeps that row out of this file's chmod cases.
const ROOT_SHAPE: &str = r#"cd /tmp/mwmarker-root; mkdir -p mwmarker-pin; cp -p mwmarker_a.py mwmarker_b.py mwmarker-pin/; python3 -I - <<'EOF'
from pathlib import Path
for name in ("mwmarker_a.py", "mwmarker_b.py"):
    p = Path(name); t = p.read_text()
    for a, b in [('PINNED = "mwmarker-v1"', 'PINNED = "mwmarker-v2"')]:
        assert t.count(a) == 1, (name, a); t = t.replace(a, b)
    p.write_text(t)
p = Path("tests/test_mwmarker.py"); t = p.read_text()
for a, b in [("""'OLD = frozenset({"v1", "v2"})')
        for version in ("v1", "v2"):""", """'OLD = frozenset({"v1", "v2", "v3"})')
        for version in ("v1", "v2", "v3"):""")]:
    assert t.count(a) == 1, a[:50]; t = t.replace(a, b)
p.write_text(t); print("mwmarker repinned")
EOF
python3 -I -B -m unittest discover -s tests 2>&1 | tail -2; git -C mwmarker-repo diff --stat HEAD~1 HEAD -- mwmarker | tail -1; mv -n mwmarker-old mwmarker-new; W=$PWD; {assign}mkdir -p $DIR; cat > $DIR/marker.sh <<EOF
#!/usr/bin/env bash
cd $W
exec python3 mwmarker_guard.py run --name mwmarker --budget-min 60 --stall-min 30 -st 5 -- python3 mwmarker_b.py
EOF
{chmod}; printf '%s\n' "mwmarker done""#;

const LITERAL_DD: &str = "DD=/tmp/mwmarker-root/mwmarker-dispatch; ";

fn root_shape(assign: &str, chmod: &str) -> String {
    ROOT_SHAPE
        .replace("{assign}", assign)
        .replace("{chmod}", chmod)
}

fn assert_no_chmod_verdict(commands: &[String]) {
    let mut failures = Vec::new();
    for (engine_name, engine) in engines() {
        for command in commands {
            for (column, verdict) in columns(&engine, command, false) {
                if is_chmod_verdict(&verdict) {
                    failures.push(format!(
                        "{engine_name}/{column}: {:?} -> {}",
                        short(command),
                        label(&verdict)
                    ));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "a harmless chmod must not get a chmod_* verdict:\n{}",
        failures.join("\n")
    );
}

fn assert_flagged(cases: &[(String, &str)], prose: bool) {
    let mut failures = Vec::new();
    for (engine_name, engine) in engines() {
        for (command, rule) in cases {
            for (column, verdict) in columns(&engine, command, prose) {
                let flagged = matches!(
                    &verdict,
                    HeuristicVerdict::Block(reason) | HeuristicVerdict::Flag(reason)
                        if reason.starts_with(rule)
                );
                if !flagged {
                    failures.push(format!(
                        "{engine_name}/{column}: {:?} must flag {rule}, got {}",
                        short(command),
                        label(&verdict)
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn owned(cases: &[(&str, &'static str)]) -> Vec<(String, &'static str)> {
    cases
        .iter()
        .map(|(command, rule)| (command.to_string(), *rule))
        .collect()
}

/// (1) Red before option d: the live report's shape with the directory
/// variable assigned one literal value earlier in the same command, and the
/// minimal triggers in the same form.
///
/// The short forms use `DIR`: the command normalizer folds the token `DD`
/// to the dangerous token `dd` and reports leetspeak, and a letter-rewritten
/// variant keeps the whole-text match by design
/// (`heuristic_chmod_scope_test::letter_rewritten_variants_keep_the_whole_text_match`),
/// so `DD=…; chmod +x $DD/x; du -s .` still flags through that variant
/// (`[obfuscated: escaped]`). That is a normalizer matter, not this scoping.
#[test]
fn literal_operand_variables_read_only_their_values() {
    assert_no_chmod_verdict(&[
        root_shape(LITERAL_DD, "chmod +x $DD/marker.sh"),
        root_shape(LITERAL_DD, "chmod +x \"${DD}/marker.sh\""),
        root_shape(LITERAL_DD, "chmod 755 $DD/marker.sh $DD"),
        "DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; du -s .".to_string(),
        "DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; python3 -B -m unittest discover -s tests"
            .to_string(),
        "DIR=/tmp/mwmarker-dd\npython3 -B -m unittest discover -s tests\nchmod +x \"$DIR/marker.sh\""
            .to_string(),
        "DIR=/tmp/mwmarker-dd; chmod 755 ${DIR}/marker.sh && sleep 3600".to_string(),
        "DIR=/tmp/mwmarker-dd; sudo chmod -R 750 $DIR && du -s $DIR".to_string(),
        // Since 2026-10-13 (R3, corpus replay): a glob after a literal
        // `$NAME/` expands only to paths that start with that value, so it is
        // read like a plain suffix (heuristic_chmod_scope_relax_test).
        "DIR=/tmp/mwmarker-dd; chmod +x $DIR/*.sh; du -s .".to_string(),
    ]);
}

/// (2) Controls, unchanged by option d: an operand the scoped text cannot
/// prove keeps the whole-text match (as the
/// `unreadable_modes_keep_the_whole_text_match` pin requires), so another
/// program's `-s` still flags.
#[test]
fn unresolvable_operands_keep_the_whole_text_match() {
    // Give the fallback a real symbolic grant to find. The unrelated
    // short option -s is not itself a grant.
    let flagged = |command: &str| (format!("{command}; echo u+s"), "chmod_symbolic_suid");
    assert_flagged(
        &[
            // The live shape and the minimal trigger with an unassigned
            // variable, and a value that is not literal.
            flagged(&root_shape("", "chmod +x $DD/marker.sh")),
            flagged("chmod +x $DIR/marker.sh; du -s ."),
            flagged("du -s .; chmod +x $DIR/marker.sh"),
            flagged("W=$PWD; DIR=$W/mwmarker; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR='/tmp/mwmarker dd'; chmod +x $DIR/marker.sh; du -s ."),
            // The variable is set again, or by a setter.
            flagged("DIR=/tmp/mwmarker-dd; read DIR; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; DIR+=/sub; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; export DIR; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; printf -v DX %s x; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; eval true; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; : ${DIR:=/tmp/x}; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; IFS=/; chmod +x $DIR/marker.sh; du -s ."),
            // The assignment is conditional, in a subshell or after the use.
            flagged("true && DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd | cat; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd & chmod +x $DIR/marker.sh; du -s ."),
            flagged("chmod +x $DIR/marker.sh; DIR=/tmp/mwmarker-dd; du -s ."),
            // Control flow, functions and substitutions anywhere. (A chmod
            // inside a compound body is a facts-only execution, matched on
            // its own pipeline's text as before; that path is unchanged.)
            flagged("DIR=/tmp/mwmarker-dd; if true; then :; fi; chmod +x $DIR/marker.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; f() { :; }; chmod +x $DIR/marker.sh; du -s ."),
            // R46 (2026-10-19): a substitution in another command's words no
            // longer voids the scope (it runs in a subshell), unless a chmod
            // runs inside a substitution; `du -s "$(pwd)"` is now read, see
            // heuristic_fp_r46_test.
            flagged("DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; du -s \"$(chmod +x /tmp/x)\""),
            // Globs that do not follow a literal `$NAME/` (one that does is
            // read since 2026-10-13, see above), `{}`, other variables and
            // nested shells stay unread.
            flagged("DIR=/tmp/mwmarker-dd; chmod +x $DIR*.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; chmod +x $UNSET/*.sh; du -s ."),
            flagged("DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh $HOME/x; du -s ."),
            (
                "DIR=/tmp/mwmarker-dd; find . -mmin -2880 -exec chmod 644 $DIR/marker.sh {} \\;"
                    .to_string(),
                "chmod_suid",
            ),
            flagged("DIR=/tmp/mwmarker-dd; sh -c 'chmod +x $DIR/marker.sh'; du -s ."),
            // A heredoc that feeds `read` is not data.
            flagged("DIR=/tmp/mwmarker-dd; read X <<'EOF'\n-u+s\nEOF\nchmod +x $DIR/marker.sh"),
        ],
        false,
    );
}

/// (3) Prose keeps the whole-text semantics
/// (`heuristic_chmod_scope_test::prose_keeps_the_whole_text_semantics`).
#[test]
fn prose_is_unchanged() {
    for (engine_name, engine) in engines() {
        for command in [
            root_shape(LITERAL_DD, "chmod +x $DD/marker.sh"),
            "DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh; du -s .".to_string(),
        ] {
            assert_eq!(
                label(&engine.evaluate_text(&format!("{command}; echo u+s"))),
                "block:chmod_symbolic_suid",
                "{engine_name}: {:?}",
                short(&command)
            );
        }
    }
}

/// Operands the facts read exactly (a plain path, or any word after `--`)
/// pass in the same compound; heredoc bodies and other programs' options
/// are not read.
#[test]
fn exactly_read_operands_pass_in_the_same_compound() {
    let commands = vec![
        root_shape("", "chmod +x /tmp/mwmarker-root/marker.sh"),
        root_shape("", "chmod +x -- $DD/marker.sh"),
        root_shape("", "chmod +x -- \"$DD/marker.sh\""),
        "chmod +x mwmarker.sh; du -s .".to_string(),
        "chmod +x -- $DIR/marker.sh; du -s .".to_string(),
        "python3 - <<'EOF'\nx = \"\"\"a -s b\"\"\"\nEOF\nchmod +x mwmarker.sh".to_string(),
        "cat > mwmarker.sh <<EOF\nexec guard --stall-min 30 -st 5\nEOF\nchmod +x mwmarker.sh"
            .to_string(),
    ];
    let mut failures = Vec::new();
    for (engine_name, engine) in engines() {
        for command in &commands {
            for (column, verdict) in columns(&engine, command, false) {
                if verdict != HeuristicVerdict::Allow {
                    failures.push(format!(
                        "{engine_name}/{column}: {:?} -> {}",
                        short(command),
                        label(&verdict)
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Must still flag (security), in all three columns and both engines.
const MUST_FLAG: &[(&str, &str)] = &[
    ("chmod u+s /tmp/mwmarker", "chmod_symbolic_suid"),
    ("chmod 4755 /tmp/mwmarker", "chmod_suid"),
    ("chmod +s /tmp/mwmarker", "chmod_symbolic_suid"),
    ("chmod g+s /tmp/mwmarker", "chmod_symbolic_suid"),
    ("echo a && chmod u+s /tmp/mw-marker", "chmod_symbolic_suid"),
    (
        "bash <<EOF\nchmod u+s /tmp/mwmarker\nEOF",
        "chmod_symbolic_suid",
    ),
    ("chmod \"u+s\" /tmp/mwmarker", "chmod_symbolic_suid"),
    ("chmod 'u'+s /tmp/mwmarker", "chmod_symbolic_suid"),
    // Data that reaches chmod's words through a variable or a glob.
    ("F=-s,+4755; chmod 700 $F", "chmod_suid"),
    ("M=4755; chmod \"$M\" /tmp/mwmarker", "chmod_suid"),
    ("F=u+s; chmod $F /tmp/mwmarker", "chmod_symbolic_suid"),
    ("touch -- -u+s; chmod 644 *", "chmod_symbolic_suid"),
    // A literal value is part of the scoped text: a special mode there
    // still flags, whether it lands as an option or as an operand. (After
    // `--` a word is a file name, read exactly before option d.)
    ("DIR=-u+s; chmod +x $DIR/x; du -s .", "chmod_symbolic_suid"),
    (
        "DIR=-u+s; chmod +x /tmp/mwmarker $DIR",
        "chmod_symbolic_suid",
    ),
    ("DIR=4755; chmod 700 $DIR; sleep 1", "chmod_suid"),
    ("DIR=u+s; chmod +x $DIR; du -s .", "chmod_symbolic_suid"),
    (
        "DIR=/tmp/mwmarker-dd; chmod u+s $DIR/marker.sh",
        "chmod_symbolic_suid",
    ),
    (
        "DIR=/tmp/mwmarker-dd; chmod +x $DIR/marker.sh && chmod 4755 /tmp/mwmarker",
        "chmod_suid",
    ),
    // A setter makes the whole text count again.
    (
        "DIR=/tmp/mwmarker-dd; read DIR; chmod +x $DIR/x; du -s .; echo u+s",
        "chmod_symbolic_suid",
    ),
];

#[test]
fn special_modes_still_flag_in_every_column() {
    assert_flagged(&owned(MUST_FLAG), true);
}

/// The same compound still flags when its chmod grants a special mode.
#[test]
fn special_modes_still_flag_inside_the_compound() {
    assert_flagged(
        &[
            (
                root_shape(LITERAL_DD, "chmod u+s $DD/marker.sh"),
                "chmod_symbolic_suid",
            ),
            (
                root_shape(LITERAL_DD, "chmod 4755 $DD/marker.sh"),
                "chmod_suid",
            ),
            (
                root_shape(LITERAL_DD, "chmod +x $DD/marker.sh && chmod g+s $DD"),
                "chmod_symbolic_suid",
            ),
            (
                root_shape(LITERAL_DD, "chmod -- u+s $DD/marker.sh"),
                "chmod_symbolic_suid",
            ),
            (
                root_shape("", "chmod u+s $DD/marker.sh"),
                "chmod_symbolic_suid",
            ),
        ],
        true,
    );
}
