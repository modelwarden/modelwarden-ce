//! W5M read-only false positives (slice W5M-pgrep, 2026-10-11).
//!
//! The live audit showed `macos_process_sweep` flags on read-only shell
//! commands. Most came from the normalized command variant: the normalizer
//! rewrites `X=$(cmd a b)`, quotes and escapes lossily, and the bounded W5M
//! parser then failed closed on the rewritten text (or on a parse budget
//! the raw pass had already used). The rest came from executables held in a
//! variable assigned a literal path in the same command.
//!
//! Every command below is inert test data: it is analysed, never executed.
//! The red cases must be `Allow`; the controls must stay non-`Allow`.

use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(name: &str, key: &str, command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "w5m-readonly".into(),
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

/// Both shell-tool columns the hooks use: Claude Code `Bash` and Codex
/// `exec_command`.
fn verdicts(engine: &HeuristicEngine, command: &str) -> [(&'static str, HeuristicVerdict); 2] {
    [
        ("bash", engine.evaluate(&call("Bash", "command", command))),
        (
            "exec_command",
            engine.evaluate(&call("exec_command", "cmd", command)),
        ),
    ]
}

fn assert_all_allow(group: &str, commands: &[String]) {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in commands {
        for (column, verdict) in verdicts(&engine, command) {
            if verdict != HeuristicVerdict::Allow {
                failures.push(format!("{column}: {command:?} -> {}", label(&verdict)));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{group}: read-only commands must be allowed:\n{}",
        failures.join("\n")
    );
}

fn assert_none_allow(group: &str, commands: &[&str]) {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in commands {
        for (column, verdict) in verdicts(&engine, command) {
            if verdict == HeuristicVerdict::Allow {
                failures.push(format!("{column}: {command:?} -> allow"));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{group}: these must stay reviewable:\n{}",
        failures.join("\n")
    );
}

fn owned(commands: &[&str]) -> Vec<String> {
    commands
        .iter()
        .map(|command| (*command).to_string())
        .collect()
}

// ---- Red-first: normalized-variant artifacts (Step 1, A'') ---------------

/// `X=$(cmd a b)` made the normalizer record `X=$(cmd`, so each `$X`
/// became an unbalanced `$(` in the variant.
#[test]
fn variant_unbalanced_substitution_from_assignment_is_not_a_process_sweep() {
    assert_all_allow(
        "V3",
        &owned(&[
            r#"X=$(echo mw-marker one); echo "$X""#,
            r#"D=$(grep -o mw-marker notes.txt | head -1); printf "%s\n" "$D" > out.txt"#,
            r#"ts=$(date -u +%H:%M) && printf '\n- %s mw-marker (note)\n' "$ts" >> notes.md && tail -3 notes.md | cut -c1-300"#,
        ]),
    );
}

/// The normalizer stripped the quotes of an expanded token, or decoded an
/// escaped quote, leaving an open quote in the variant only. The first
/// input is the shape of audit event d5ee9a53 (read-only `pgrep -fc`).
#[test]
fn variant_open_quote_is_not_a_process_sweep() {
    assert_all_allow(
        "V2",
        &owned(&[
            r#"D=$(echo mw-marker); echo "db=$D running=$(pgrep -fc mw-marker)""#,
            r#"D=$(echo mw-marker); psql -c "select 1 where x='$D'""#,
            r"echo mw-marker don\'t",
        ]),
    );
}

/// The truncated `$(grep` swallowed an arithmetic expansion, leaving a
/// stray `)` or a `$`-led fragment in the variant.
#[test]
fn variant_malformed_paren_is_not_a_process_sweep() {
    assert_all_allow(
        "V4",
        &owned(&[
            r#"L=$(grep -n mw-marker notes.txt | cut -d: -f1); sed -n "${L},$((L+30))p" notes.txt"#,
        ]),
    );
}

/// The raw pass and the variant shared one parser budget; the variant of
/// an ordinary 18-statement command exhausted it.
#[test]
fn variant_shared_budget_exhaustion_is_not_a_process_sweep() {
    let chain = (0..18)
        .map(|index| format!("echo mw-marker-{index}"))
        .collect::<Vec<_>>()
        .join("; ")
        .replacen("; echo mw-marker-1;", ";  echo mw-marker-1;", 1);
    assert!(
        chain.contains(";  echo"),
        "precondition: the variant differs"
    );
    assert_all_allow("V1", &[chain]);
}

// ---- Red-first: same-command literal executable (Step 2, C) ------------

#[test]
fn literal_same_command_executable_is_resolved() {
    assert_all_allow(
        "C",
        &owned(&[
            "PW=/usr/bin/echo; cd /tmp && $PW mw-marker",
            r#"T=/usr/bin/printf; $T "%s\n" mw-marker | cut -c1-5"#,
            "T=/usr/bin/printf && ${T} mw-marker",
        ]),
    );
}

// ---- Controls: must stay reviewable --------------------------------------

#[test]
fn resolved_literal_kill_keeps_its_first_attribution() {
    let engine = HeuristicEngine::new();
    for command in ["CMD=kill; $CMD -TERM -1", "CMD=kill; ${CMD} -TERM -1"] {
        for (column, verdict) in verdicts(&engine, command) {
            assert_eq!(
                verdict,
                HeuristicVerdict::Flag("macos_process_sweep".into()),
                "{column}: a resolved broad kill must stay a macOS process sweep: {command}"
            );
        }
    }
}

/// Literal resolution only applies when the value provably reaches the
/// use in the same shell; every other shape stays fail-closed.
#[test]
fn unprovable_variable_executables_stay_reviewable() {
    assert_none_allow(
        "C limits",
        &[
            "a=kill; $a -TERM -1",
            "X=/usr/bin/echo; X=kill; $X -TERM -1",
            "X=/usr/bin/echo; X+=x; $X mw-marker",
            "X=/usr/bin/echo | cat; $X mw-marker",
            "X=/usr/bin/echo & $X mw-marker",
            "(X=/usr/bin/echo); $X mw-marker",
            "read X; $X mw-marker",
            "X=$(echo kill); $X -TERM -1",
            r#"X="/usr/bin/echo mw"; $X"#,
            "X=/usr/bin/echo mw-cmd; $X mw-marker",
            "X=/usr/bin/echo; source ./mw.env; $X mw-marker",
            "X=/usr/bin/echo; timeout 5 $X mw-marker",
            "X=/usr/bin/echo\ncat <<EOF\nmw-marker\nEOF\n$X mw-marker",
            "$X mw-marker",
        ],
    );
}

/// pgrep output feeding a kill is process control.
#[test]
fn pgrep_fed_kills_stay_reviewable() {
    assert_none_allow(
        "pgrep feeds kill",
        &[
            "pgrep -f mw-marker | xargs kill",
            "pgrep -f mw-marker | xargs -r kill -TERM",
            "kill $(pgrep -f mw-marker)",
            "for p in $(pgrep -f mw-marker); do kill $p; done",
            "killall mw-marker",
            "pkill -9 -f mw-marker",
        ],
    );
}

/// Real-shell obfuscation is already dynamic in the raw pass.
#[test]
fn obfuscated_and_dynamic_controls_stay_reviewable() {
    assert_none_allow(
        "obfuscation",
        &[
            "kill${IFS}-TERM${IFS}-1",
            "{kill,-TERM,-1}",
            r"$'\x6b\x69\x6c\x6c' -TERM -1",
            "$CMD -TERM -1",
            "k${X}ill -TERM -1",
            "$(printf kill) -TERM -1",
            r#"eval "$CMD""#,
            r#"bash -c "$SCRIPT""#,
            "($CMD -TERM -1)",
        ],
    );
}

/// Positive findings that only the normalized or decoded variant sees are
/// kept: a script piped or fed to a shell, and a shell named by escapes.
#[test]
fn variant_positive_findings_are_kept() {
    assert_none_allow(
        "variant positives",
        &[
            "echo 'kill -TERM -1' | sh",
            "cat <<EOF | bash\nmwmarkercmd --go\nEOF",
            r"\x62ash ./mw-missing.sh",
        ],
    );
    let engine = HeuristicEngine::new();
    for (column, verdict) in verdicts(&engine, "cat <<EOF | bash\nmwmarkercmd --go\nEOF") {
        assert_eq!(
            verdict,
            HeuristicVerdict::Flag("unresolved_script_execution".into()),
            "{column}: a heredoc piped to a shell stays an unresolved script execution"
        );
    }
}

// ---- Read-only pgrep guards ------------------------------------------------

#[test]
fn read_only_pgrep_forms_are_allowed() {
    assert_all_allow(
        "read-only pgrep",
        &owned(&[
            "pgrep -af mw-marker",
            "pgrep -fc mw-marker",
            r#"echo "running=$(pgrep -fc mw-marker)""#,
            r#"[ -n "$(pgrep -f mw-marker)" ] && echo up"#,
            "pgrep -af 'mw-marker' | grep -v pgrep | cut -c1-80",
        ]),
    );
}

// ---- Replay measurement (explicit opt-in) -----------------------------------

fn has_process_word(command: &str) -> bool {
    command
        .split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .any(|word| matches!(word, "kill" | "pkill" | "killall" | "xargs"))
        || command.contains("os.kill")
}

/// Replays a corpus of audited commands and prints verdict counts per class
/// (no command text). The corpus path comes only from
/// `MW_W5M_REPLAY_CORPUS`; there is no default path.
#[test]
#[ignore = "replay over an explicitly supplied corpus; set MW_W5M_REPLAY_CORPUS"]
fn w5m_audit_replay_counts() {
    use std::collections::BTreeMap;

    let path = std::env::var("MW_W5M_REPLAY_CORPUS")
        .expect("set MW_W5M_REPLAY_CORPUS to a replay corpus JSONL path; there is no default");
    let text = std::fs::read_to_string(&path).expect("replay corpus is readable");
    let mut normalizer_off = ModelWardenConfig::default_valid();
    normalizer_off.command_normalizer.enabled = false;
    let engines = [
        ("engine_new", HeuristicEngine::new()),
        (
            "config_default",
            HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
        ),
        (
            "config_normalizer_off",
            HeuristicEngine::from_config(&normalizer_off),
        ),
    ];
    let mut counts: BTreeMap<String, BTreeMap<&str, BTreeMap<String, usize>>> = BTreeMap::new();
    let mut totals: BTreeMap<&str, BTreeMap<String, usize>> = BTreeMap::new();
    let mut allowed_with_process_word: Vec<String> = Vec::new();
    let mut rows = 0usize;
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("corpus row parses");
        let field = |name: &str| row[name].as_str().unwrap_or_default().to_string();
        let tool = field("tool_name");
        let key = if tool == "exec_command" {
            "cmd"
        } else {
            "command"
        };
        let command = field("command");
        let tool_call = ToolCall {
            provider: field("provider"),
            call_id: "w5m-replay".into(),
            name: tool,
            arguments: serde_json::json!({ key: command }),
            index: None,
        };
        rows += 1;
        for (name, engine) in &engines {
            let verdict = label(&engine.evaluate(&tool_call));
            let verdict = verdict.split(" [").next().unwrap_or(&verdict).to_string();
            if *name == "engine_new" && verdict == "allow" && has_process_word(&command) {
                allowed_with_process_word.push(field("event_id"));
            }
            *counts
                .entry(field("class"))
                .or_default()
                .entry(name)
                .or_default()
                .entry(verdict.clone())
                .or_default() += 1;
            *totals.entry(name).or_default().entry(verdict).or_default() += 1;
        }
    }
    let report = serde_json::json!({
        "rows": rows,
        "totals": totals,
        "by_class": counts,
        "engine_new_allowed_with_process_word": allowed_with_process_word,
    });
    println!("W5M_REPLAY_REPORT {report}");
}

// ---- Step 3: honest reason for an unresolved dynamic executable ------------

fn assert_reason(group: &str, reason: &str, commands: &[&str]) {
    let engine = HeuristicEngine::new();
    let expected = HeuristicVerdict::Flag(reason.into());
    let mut failures = Vec::new();
    for command in commands {
        for (column, verdict) in verdicts(&engine, command) {
            if verdict != expected {
                failures.push(format!("{column}: {command:?} -> {}", label(&verdict)));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{group}: expected flag:{reason}:\n{}",
        failures.join("\n")
    );
}

/// A program this text pass cannot resolve, in a command that names no
/// process control, is still reviewed, but as what it is: an unresolved
/// dynamic execution, not a macOS process sweep.
#[test]
fn whole_word_dynamic_executables_get_an_honest_reason() {
    assert_reason(
        "unresolved dynamic execution",
        "unresolved_dynamic_execution",
        &[
            "$MW_TOOL --version",
            "${MW_TOOL} status mw-marker",
            r#""$MW_TOOL" status mw-marker"#,
            "$(mw_tool_path) --version",
            "`mw_tool_path` --version",
            "D=$(mktemp -d); setsid -f $D/launch.sh",
        ],
    );
}

/// Kill-shaped arguments, a partial or decoded `kill` word, any process
/// word in the text, and opaque eval or shell payloads keep the sweep label.
#[test]
fn process_shaped_dynamic_executables_keep_the_sweep_reason() {
    assert_reason(
        "sweep attribution",
        "macos_process_sweep",
        &[
            "$CMD -TERM -1",
            "${CMD} -9 1234",
            "$MW_TOOL -s TERM 1234",
            "$MW_TOOL --signal=KILL 1234",
            "k${X}ill --version",
            "$'ki'll --version",
            "$MW_TOOL --version; echo kill-switch",
            r#"eval "$CMD""#,
            r#"bash -c "$SCRIPT""#,
        ],
    );
}

// ---- Step 4: bare group bodies are analysed, not failed closed --------------

#[test]
fn bare_group_bodies_with_expansions_are_analysed() {
    assert_all_allow(
        "group bodies",
        &owned(&[
            r#"(cd "$HOME" && echo mw-marker)"#,
            r#"for d in a b; do (cd "$d" && echo mw-marker); done"#,
            "(time make -j$(nproc)) > build.log",
            r#"(echo "$HOME"; echo mw-marker)"#,
        ]),
    );
}

/// Hazardous group bodies still flag through the nested analysis.
#[test]
fn hazardous_group_bodies_stay_reviewable() {
    assert_none_allow(
        "hazardous group bodies",
        &[
            r#"(cd "$d" && kill -TERM -1)"#,
            "(X=kill; $X -TERM -1)",
            "($CMD -TERM -1)",
            r#"(cd "$d"; $CMD)"#,
            r#"(eval "$CMD")"#,
            r#"(bash -c "$SCRIPT")"#,
            r#"(cd "$d" && pkill -9 -f mw-marker)"#,
            "(for p in $(pgrep -f mw-marker); do kill $p; done)",
            r#"(cd "$d" && pgrep -f mw-marker | xargs kill)"#,
        ],
    );
}
