//! False positive 99902df9 (2026-10-13): `chmod 700 $D` with
//! `D=$(mktemp -d …)` was hard-blocked as a SUID chmod because the row's
//! regex matched `curl -s` elsewhere in the command. A variable bound once to
//! `$(mktemp … TEMPLATE)` with literal arguments is a path that can never be
//! an option, so the mode is known and decides; anything less exact keeps
//! the whole-text fallback.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "chmod-mktemp".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn chmod_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(rule) if rule.starts_with("chmod"))
}

const TAIL: &str =
    "; echo $D > /var/tmp/mw-dir.txt; curl -s -m 5 http://127.0.0.1:23790/health; echo; echo $D";

#[test]
fn a_mktemp_directory_keeps_its_numeric_mode() {
    for assignment in [
        "D=$(mktemp -d /var/tmp/mw-activation.XXXXXX)",
        "D=\"$(mktemp -d /var/tmp/mw-activation.XXXXXX)\"",
        "D=$(mktemp -d -p /var/tmp mw-activation.XXXXXX)",
        "D=$(mktemp --directory --tmpdir=/var/tmp mw.XXXXXX)",
    ] {
        let command = format!("{assignment}; chmod 700 $D{TAIL}; echo u+s");
        assert!(
            !chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}

#[test]
fn a_real_setuid_mode_still_blocks() {
    for mode in ["u+s", "g+s", "4755", "2755"] {
        let command = format!("D=$(mktemp -d /var/tmp/mw.XXXXXX); chmod {mode} $D{TAIL}");
        assert!(
            chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}

#[test]
fn a_value_that_is_not_exactly_mktemp_keeps_the_fallback() {
    for assignment in [
        // Unknown output, environment-dependent or ambiguous forms.
        "D=$(cat /var/tmp/mode)",
        "D=$(mktemp -t mw.XXXXXX)",
        "D=$(mktemp -d)",
        "D=$(mktemp -d $BASE/mw.XXXXXX)",
        "D=$(mktemp -d /var/tmp/a.XXXXXX)x",
        // Bound twice, or only conditionally.
        "D=$(mktemp -d /var/tmp/a.XXXXXX); D=$(mktemp -d /var/tmp/b.XXXXXX)",
        "true && D=$(mktemp -d /var/tmp/a.XXXXXX)",
    ] {
        let command = format!("{assignment}; chmod 700 $D{TAIL}; echo u+s");
        assert!(
            chmod_block(&verdict(&command)),
            "{command}: {:?}",
            verdict(&command)
        );
    }
}
