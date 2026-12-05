//! A landing post appended with `cat >> queue.md <<'EOF'` was hard-blocked as
//! `chmod_suid` on 3758. No chmod program runs: the word sits only in the
//! quoted heredoc body that `cat` appends as data, next to a `2026-10-19T…Z`
//! date. The R6 data-only proof refused the whole text because an earlier
//! `python3 -I /abs/x.py` runs a script file. That script's content is outside
//! the text, so it is now admitted when nothing in the text can reach it.
//!
//! Every input is inert data; nothing is executed.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-r52".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn chmod_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"))
}

const WINDOW: &str =
    "python3 -I /path/to/modelwarden/docs/evidence/root-tools/window.py close d620d0";
const POST: &str = "cat >> /path/to/modelwarden/docs/notes/queue.md <<'EOF'
- 2026-10-19T16:05Z Verifier LANDED: R46: chmod literal scope reads EXIT-only traps. Restart 26 next.
EOF
echo posted";

/// The blocked call, verbatim in shape.
#[test]
fn r52_a_chmod_word_in_appended_heredoc_data_is_not_a_suid_chmod() {
    for command in [
        format!("{WINDOW} 2>&1 | tail -2 | cut -c1-200; {POST}"),
        format!("{WINDOW}; {POST}"),
        format!(
            "python3 -I -B {}/x.py --out /var/tmp/r52/update.json; {POST}",
            "/home/user/tools"
        ),
    ] {
        let result = verdict(&command);
        assert!(!chmod_block(&result), "{command}: {result:?}");
    }
}

/// Every shape where the text can reach the script, its imports or its
/// arguments, or runs a chmod itself, keeps the whole-text match.
#[test]
fn r52_a_script_the_text_can_reach_keeps_the_fallback() {
    // The landing post's line: the row matches it before any scoping. (A
    // body such as `chmod 4755 /bin/sh` or `os.system('chmod 4755 …')` never
    // reaches this row; the heredoc rows and the judge cover those.)
    let body = "<<'EOF'\n- 2026-10-19T16:05Z R46: chmod literal scope reads EXIT-only traps.\nEOF";
    let commands = [
        // The text writes the script, or a module beside it, then runs it.
        format!("cat > /var/tmp/r52/s.py {body}\npython3 -I /var/tmp/r52/s.py"),
        format!("cat > /var/tmp/r52/json.py {body}\npython3 -I /var/tmp/r52/main.py"),
        format!("cat > /var/tmp/r52/pkg/json.py {body}\npython3 -I /var/tmp/r52/main.py"),
        format!("tee /var/tmp/r52/s.py {body}\npython3 -I /var/tmp/r52/s.py"),
        // A relative write's folder is not known.
        format!("cd /var/tmp/r52; cat > json.py {body}\npython3 -I /var/tmp/r52/main.py"),
        // The script reads the text's data on stdin, or a file the text wrote.
        format!("cat {body} | python3 -I /opt/r52/x.py"),
        format!("python3 -I /opt/r52/x.py {body}"),
        format!("python3 -I /opt/r52/x.py < /var/tmp/r52/in; {POST}"),
        format!("cat > /var/tmp/r52/run.sh {body}\npython3 -I /opt/r52/x.py /var/tmp/r52/run.sh"),
        // Not isolated, not absolute, not plain, or handed chmod.
        format!("python3 /opt/r52/x.py; {POST}"),
        format!("python3 -I r52/x.py; {POST}"),
        format!("python3 -I /opt/r52/../r52/x.py; {POST}"),
        format!("python3 -I -c 'import os' /opt/r52/x.py; {POST}"),
        format!("python3 -I /opt/r52/x.py 'chmod 4755 /bin/sh'; {POST}"),
        format!("python3 -I \"$S\"/x.py; {POST}"),
        // A path through `..` reaches a written script.
        format!("cat > /var/tmp/r52/s.py {body}\npython3 -I /var/tmp/x/../r52/s.py"),
        // Inline code in an attached `-c` runs before the script.
        format!("python3 -I '-cimport os' /opt/r52/x.py; {POST}"),
        // A script file the facts record but R52 did not admit.
        format!("python3 -I - /opt/r52/y.py <<'EOF'\nprint(1)\nEOF\n{POST}"),
        // A real setuid chmod still blocks beside the script.
        format!("{WINDOW}; chmod 4755 /var/tmp/r52/x; {POST}"),
    ];
    let wrong: Vec<String> = commands
        .iter()
        .map(|command| (command, verdict(command)))
        .filter(|(_, result)| !chmod_block(result))
        .map(|(command, result)| format!("{command}: {result:?}"))
        .collect();
    assert!(wrong.is_empty(), "{}", wrong.join("\n----\n"));
}
