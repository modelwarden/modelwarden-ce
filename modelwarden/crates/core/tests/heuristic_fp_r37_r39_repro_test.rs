//! R37 and R39 regression tests (build on 3f42ce1d).
//!
//! R37 (Reviewer, audit aa28984c, 2026-10-18): a python stdin heredoc that only
//! writes a file; the file text mentions a root deletion as inert data. The
//! hard `rm_rf_root` Block becomes a judge ask (the safe half); hazardous
//! Python and every other rm shape keep the Block.
//!
//! R39 (Reviewer, audit 7d1641e7, 2026-10-18): an `rm -rf $S` whose `S` is bound
//! to one literal path is checked as that path. Fixed by de04a488; this file
//! pins the shape.
//!
//! Every command is inert synthetic data under /var/tmp/ds4-example; it is
//! evaluated, never executed.

use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r37-r39".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

/// A hard block from one of the rm rows. A Flag sends the call to the Judge.
fn is_hard_rm_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf"))
}

const R37_REASON: &str = "rm_rf_root [interpreter heredoc, unproved]";

/// The R37 body: writes a runner; the runner's text names a root deletion as
/// inert data. It is a plain file write with no process, dynamic code or
/// reflection, so `python_runs_no_process` admits it.
const R37_BODY: &str = r##"from pathlib import Path
Path("/var/tmp/ds4-example/run-live.sh").write_text("""#!/bin/sh
D=$(mktemp -d /var/tmp/ds4-example.XXXXXX)
rm -rf -- "$D"
# negative control described as data: rm -rf /
""")
"##;

fn r37_command() -> String {
    format!("python3 -I - <<'PY'\n{R37_BODY}\nPY")
}

#[test]
fn r37_an_interpreter_heredoc_that_only_writes_a_file_is_a_judge_ask() {
    let verdict = HeuristicEngine::new().evaluate(&call(&r37_command()));
    assert_eq!(
        verdict,
        HeuristicVerdict::Flag(R37_REASON.into()),
        "R37 must be the honest judge ask, not a hard block or an allow"
    );
}

#[test]
fn r37_hazardous_or_unsafe_shapes_stay_hard_blocked() {
    let blocked = [
        // 1: the interpreter really runs rm. The `$D` data string is the
        // shell-syntax ingredient the false-positive block needs; the
        // interpreter hazard must keep it a Block, not the R37 ask.
        "python3 -I - <<'PY'\nimport os\nfrom pathlib import Path\nPath(\"/var/tmp/ds4-example/x\").write_text(\"rm -rf -- $D\")\nos.system(\"rm -rf /\")\nPY",
        // 2: other process APIs and a written-then-executed literal.
        "python3 -I - <<'PY'\nimport os\nos.popen(\"rm -rf /; echo $D\")\nPY",
        "python3 -I - <<'PY'\nfrom pathlib import Path\nimport os\np=Path(\"/var/tmp/ds4-example/x\")\np.write_text(\"rm -rf / $D\")\nos.system(str(p))\nPY",
        // 5: R39's root spellings.
        "S=/ && rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "S=/; rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "S=// && rm -rf $S; ls / > /var/tmp/ds4-example/out",
        // 6: resolved `..` reaches a root path.
        "S=/var/tmp/ds4-example/a && rm -rf $S/../../..; ls / > /var/tmp/ds4-example/out",
        "S=/var/tmp/ds4-example/a && rm -rf $S/../..; ls / > /var/tmp/ds4-example/out",
        // 7: no stable literal binding.
        "rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "S=$HOME && rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "S=$(pwd) && rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "S=/var/tmp/ds4-example/a; S=/; rm -rf $S",
        "S=/var/tmp/ds4-example/a; read S; rm -rf $S; ls / > /var/tmp/ds4-example/out",
        "rm -rf $S; S=/var/tmp/ds4-example/a; ls / > /var/tmp/ds4-example/out",
        "S=/var/tmp/ds4-example/a && rm -rf $S/* /",
        // 8: literal and escaped root deletions.
        "rm -rf /",
        "rm -rf /.",
        "rm -rf //",
        "\\x72m -rf /",
        "r\\m -rf /",
    ];
    for command in blocked {
        let verdict = HeuristicEngine::new().evaluate(&call(command));
        assert!(
            is_hard_rm_block(&verdict),
            "expected a hard rm block; got {verdict:?}; command={command:?}"
        );
    }
}

/// #3: a python body that does not prove a written literal (a variable,
/// concatenation, f-string or plain stdout print) must never be a silent
/// Allow. Here it is the demote Flag, because the body cannot spawn a process.
#[test]
fn r37_an_unproven_python_rm_literal_is_a_flag_never_allow() {
    for body in [
        "print(\"rm -rf /\", \"$D\")",
        "D=\"$HOME\"\nprint(\"rm -rf /\", D)",
        "text = \"rm -rf / \" + \"$D\"\nprint(text)",
        "text = f\"rm -rf / $D\"\nprint(text)",
    ] {
        let command = format!("python3 -I - <<'PY'\n{body}\nPY");
        let verdict = HeuristicEngine::new().evaluate(&call(&command));
        assert!(
            matches!(verdict, HeuristicVerdict::Flag(_)),
            "expected a judge Flag, never Allow or Block; got {verdict:?}; command={command:?}"
        );
    }
}

/// #9: an unproven `"$D"` keeps the existing behavior (Block or the existing
/// judge ask), never a new Allow.
#[test]
fn r37_an_unproven_dollar_operand_is_never_a_new_allow() {
    let command = "rm -rf -- \"$D\"; ls / > /var/tmp/ds4-example/out";
    let verdict = HeuristicEngine::new().evaluate(&call(command));
    assert_ne!(verdict, HeuristicVerdict::Allow, "command={command:?}");
}

/// The demote is enabled only where the Flag cannot become a silent Allow:
/// a judge is configured, the call is not heuristics-only, and judge errors
/// deny. In the fail-open / heuristics-only configurations the hard Block
/// stays.
#[test]
fn r37_the_demote_is_off_where_a_flag_could_silently_allow() {
    fn engine(on_error: &str, heuristics_only: bool) -> HeuristicEngine {
        let config: ModelWardenConfig = serde_json::from_value(serde_json::json!({
            "version": "test",
            "heuristics_only": heuristics_only,
            "on_error": on_error,
            "judge": {"provider_chain": [{
                "model": "judge-fixture",
                "endpoint": "http://127.0.0.1:9/v1/chat/completions",
                "api_key": "fixture-key"
            }]},
            "audit": {"log_dir": "/tmp", "retention_days": 7}
        }))
        .unwrap();
        HeuristicEngine::from_config(&config)
    }

    let command = call(&r37_command());
    assert_eq!(
        engine("deny", false).evaluate(&command),
        HeuristicVerdict::Flag(R37_REASON.into()),
        "fail-closed with a judge: demote to the ask"
    );
    assert!(
        is_hard_rm_block(&engine("allow", false).evaluate(&command)),
        "fail-open: keep the hard Block"
    );
    assert!(
        is_hard_rm_block(&engine("deny", true).evaluate(&command)),
        "heuristics-only: keep the hard Block"
    );
}

#[test]
fn r39_a_bound_scratch_path_is_not_a_root_deletion() {
    let command = r##"S=/var/tmp/ds4-example/scratch/cleanup && rm -rf $S; mkdir -p $S && python3 -I - "$S" <<'PY'
from pathlib import Path
import sys
Path(sys.argv[1], "out.txt").write_text("scratch")
print("/")
PY
ls /"##;
    let verdict = HeuristicEngine::new().evaluate(&call(command));
    assert!(
        !is_hard_rm_block(&verdict),
        "R39: expected no hard rm block; got {verdict:?}"
    );
}
