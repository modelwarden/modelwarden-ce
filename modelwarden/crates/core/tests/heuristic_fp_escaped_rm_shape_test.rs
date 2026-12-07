//! Escaped-rm shape (worker-2, events 9c8e660b and 88e131f0, 2026-10-26/27):
//! `rm_rf_root [obfuscated: escaped]` hard-blocked two test-script edits whose
//! only "ingredients" were unrelated: a `$(printf`/`$(echo` substitution, a
//! `read -r` or `rm -f -- "$SOCK"`, and a `\t`/`\n` escape somewhere in the
//! script. The row attributes root deletion, so its hard Block now needs that
//! shape: recursive and force flags followed by a root target, raw or decoded
//! (only the program word may be hidden). Without it, code that may run goes to
//! the judge as `rm_rf_root [obfuscated: escaped, unproved]`, never a silent
//! allow.
//!
//! All commands, including the destructive positive controls, are inert data.

use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn calls(command: &str) -> [ToolCall; 2] {
    [("bash", "command"), ("exec_command", "cmd")].map(|(name, key)| ToolCall {
        provider: "openai".into(),
        call_id: "fp-escaped-rm-shape".into(),
        name: name.into(),
        arguments: serde_json::json!({key: command}),
        index: None,
    })
}

/// 88e131f0's shape: a gate script written by a quoted heredoc and then run.
/// Its body removes its own test socket and uses `\t`/`\n` in awk and
/// printf-style strings, next to an unrelated `$(echo … | tr …)`.
const WRITTEN_AND_RUN_GATE_SCRIPT: &str = r#"cd tests && cat > gate5_agent_state.sh <<'EOF'
#!/usr/bin/env bash
set -u
SOCK="$WORK/fake-agent.sock"
lid_of() { ctl list | awk -F'\t' -v id="$1" '$1=="PANE" && $2==id{print $8}'; }
start_agent() {
    rm -f -- "$SOCK"
    ctl send-text "$id" "$WORK/bin/codex $HERE/fake_tui.py $SOCK codex\n" >/dev/null
    for _ in $(seq 1 100); do [ -S "$SOCK" ] && break; sleep 0.1; done
}
start_agent
echo "GATE $(echo "$GATE" | tr a-z A-Z) done"
EOF
timeout 300 bash tests/gate5_agent_state.sh build-dir "$E" 2>&1 | tail -30"#;

/// 9c8e660b's shape: a Python stdin heredoc that rewrites a test script. The
/// replaced text holds `read -r`, `$(printf …)` and escaped `\\n`/`\\t`.
const PYTHON_EDIT_OF_A_GATE_SCRIPT: &str = r#"cd tests && python3 - <<'EOF'
from pathlib import Path
p = Path('gate4_agent_resume.sh')
t = p.read_text()
a = '''read -r LL LL2 < <(new_pane "$WORK" run)
'''
b = '''read -r LL LL2 < <(new_pane "$WORK" run)
read -r MM LM < <(new_pane "$WORK" run)
PM=$(pgrep -P "$(ctl list | awk -F'\\t' -v l="$LM" '$1=="PANE" && $8==l{print $3}')" -x node | head -1)
ID_M=$(printf '00000000-0000-4000-9000-%012d' "$PM")
printf '%s\\n' "$NEW" | grep -F -- "[--session-id] [$ID_M]"
'''
assert t.count(a) == 1, 'a'
p.write_text(t.replace(a, b))
EOF
bash -n gate4_agent_resume.sh && echo syntax-ok"#;

#[test]
fn unrelated_substitution_flag_and_escape_go_to_the_judge_not_a_hard_block() {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in [WRITTEN_AND_RUN_GATE_SCRIPT, PYTHON_EDIT_OF_A_GATE_SCRIPT] {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            // A judge Flag: this row's, or an earlier, more specific one
            // (`unresolved_script_execution`, `python_source_hazard`).
            let judged = matches!(&verdict, HeuristicVerdict::Flag(_));
            if !judged {
                failures.push(format!(
                    "{} must go to the judge, not a hard Block or an allow: {verdict:?}; command={command:?}",
                    call.name,
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

#[test]
fn a_hidden_program_word_with_the_root_deletion_shape_stays_blocked() {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in [
        // The same written-and-run script, with the root deletion in it.
        "cat > /tmp/mwmarker.sh <<'SH'\nrm -f -- \"$SOCK\"\n$(printf '\\162\\155') -rf /\nSH\nbash /tmp/mwmarker.sh",
        "cat > /tmp/mwmarker.sh <<'SH'\n$(printf '\\162\\155') -r -f /\nSH\nsh /tmp/mwmarker.sh",
        "cat > /tmp/mwmarker.sh <<'SH'\n$(echo -e '\\x72\\x6d') -fr /*\nSH\nsh /tmp/mwmarker.sh",
        "python3 - <<'PY'\nimport os\nos.system(\"$(printf '\\\\162\\\\155') -rf /\")\nPY",
        "$(printf '\\162\\155') --recursive --force /",
        // A home wipe is as final as a root wipe (review #3434, review #3435).
        "cat > /tmp/mwmarker.sh <<'SH'\n$(printf '\\162\\155') -rf ~\nSH\nsh /tmp/mwmarker.sh",
        "cat > /tmp/mwmarker.sh <<'SH'\n$(printf '\\162\\155') -rf \"$HOME\"\nSH\nsh /tmp/mwmarker.sh",
        "cat > /tmp/mwmarker.sh <<'SH'\n$(printf '\\162\\155') -r -f ${HOME}/\nSH\nsh /tmp/mwmarker.sh",
        "$(printf '\\162\\155') -fr ~/",
    ] {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            if !matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root"))
            {
                failures.push(format!(
                    "{} must keep the rm_rf_root hard Block: {verdict:?}; command={command:?}",
                    call.name,
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// review #3439, review #3450: when the target is hidden too, the text has no
/// literal root shape. With a judge that is a review (Flag), without one the
/// Block stays (the guard test below); never a silent Allow.
#[test]
fn a_hidden_target_with_a_hidden_program_word_is_never_allowed() {
    let engine = HeuristicEngine::new();
    let mut failures = Vec::new();
    for command in [
        "T=/; $(printf '\\x72\\x6d') -rf \"$T\"",
        "T=\"$HOME\"; $(printf '\\x72\\x6d') -rf \"$T\"",
        "$(printf '\\x72\\x6d') -rf \"$(echo /)\"",
        "cat > /tmp/mwmarker.sh <<'SH'\nT=/\n$(printf '\\162\\155') -r -f \"$T\"\nSH\nsh /tmp/mwmarker.sh",
    ] {
        for call in calls(command) {
            let verdict = engine.evaluate(&call);
            if matches!(verdict, HeuristicVerdict::Allow) {
                failures.push(format!(
                    "{} must be reviewed, never allowed: {verdict:?}; command={command:?}",
                    call.name
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// review #3435: the unproved Flag is only for a pipeline where a judge reviews
/// it. Heuristics-only, no judge provider, or judge errors that allow (the
/// R37 guard) keep today's hard Block.
#[test]
fn without_a_judge_to_review_it_the_escaped_row_keeps_the_block() {
    fn engine(on_error: &str, heuristics_only: bool, with_judge: bool) -> HeuristicEngine {
        let chain = if with_judge {
            serde_json::json!([{
                "model": "judge-fixture",
                "endpoint": "http://127.0.0.1:9/v1/chat/completions",
                "api_key": "fixture-key"
            }])
        } else {
            serde_json::json!([])
        };
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "test",
            "heuristics_only": heuristics_only,
            "on_error": on_error,
            "judge": {"provider_chain": chain},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        HeuristicEngine::from_config(&config)
    }
    let escaped_block = |verdict: &HeuristicVerdict| matches!(verdict, HeuristicVerdict::Block(reason) if reason == "rm_rf_root [obfuscated: escaped]");
    let mut failures = Vec::new();
    for command in [WRITTEN_AND_RUN_GATE_SCRIPT, PYTHON_EDIT_OF_A_GATE_SCRIPT] {
        for call in calls(command) {
            let judged = engine("deny", false, true).evaluate(&call);
            if !matches!(judged, HeuristicVerdict::Flag(_)) {
                failures.push(format!(
                    "{}: a judge reviews it, expected a Flag: {judged:?}",
                    call.name
                ));
            }
            for (setup, on_error, heuristics_only, with_judge) in [
                ("fail-open judge errors", "allow", false, true),
                ("heuristics-only", "deny", true, true),
                ("no judge provider", "deny", false, false),
            ] {
                let verdict = engine(on_error, heuristics_only, with_judge).evaluate(&call);
                if !escaped_block(&verdict) {
                    failures.push(format!(
                        "{} under {setup}: expected the hard Block: {verdict:?}",
                        call.name
                    ));
                }
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
