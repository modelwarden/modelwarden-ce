//! R39: an `rm -rf` whose operand is a variable bound, earlier in the same
//! command, to one exact literal path is checked as that path.
//!
//! All commands are inert data under /tmp/mwmarker; none is run. The live
//! proxy hard-blocked reviewer's scratch cleanup as `rm_rf_root` (audit
//! 7d1641e7, 2026-10-18): `S=/tmp/…/cleanup-sim && rm -rf $S; …`. The rm
//! row cleared a whole-text match only when every `rm`'s own words were exact
//! literals; the chmod rows already resolve such bindings (R8 literal scope).

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "openai".into(),
        call_id: "fp-r39".into(),
        name: "bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

/// A hard block from one of the rm rows. A Flag sends the call to the Judge.
fn is_hard_rm_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf"))
}

/// A later `/` in the text (an unrelated `ls /`) makes the whole-text match;
/// only the rm's own resolved words decide. No hard block; the Judge may still
/// review the call (the `rm_rf_system` Flag).
#[test]
fn r39_an_rm_of_a_literal_bound_variable_is_not_a_root_deletion() {
    let engine = HeuristicEngine::new();
    for command in [
        "S=/tmp/mwmarker/cleanup && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=/tmp/mwmarker/cleanup; rm -rf \"$S\"; ls / > /tmp/mwmarker/out",
        "D=/tmp/mwmarker/cleanup && rm -rf ${D}/sub; ls / > /tmp/mwmarker/out",
        "S=/tmp/mwmarker/cleanup && rm -rf $S && mkdir -p $S && ls / > /tmp/mwmarker/out",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(
            !is_hard_rm_block(&verdict),
            "{verdict:?}; command={command:?}"
        );
    }
}

/// Unknown, derived, rebound, late, root, escaping or setter-touched values
/// keep the verdict.
#[test]
fn r39_unknown_or_unsafe_bindings_keep_the_root_deletion_verdict() {
    let engine = HeuristicEngine::new();
    for command in [
        "rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=$HOME && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=$(pwd) && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=/ && rm -rf $S",
        "S=/ && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=/. && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=// && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=/tmp/mwmarker/a; S=/; rm -rf $S",
        "S=/tmp/mwmarker/a; read S; rm -rf $S; ls / > /tmp/mwmarker/out",
        "rm -rf $S; S=/tmp/mwmarker/a; ls / > /tmp/mwmarker/out",
        "S=/tmp/mwmarker/a && rm -rf $S/../../..",
        "S=/tmp/mwmarker/a && rm -rf $S/../..; ls / > /tmp/mwmarker/out",
        "S=$(mktemp -d /tmp/mwmarker/x.XXXXXX) && rm -rf $S; ls / > /tmp/mwmarker/out",
        "S=/tmp/mwmarker/a && rm -rf $S/* /",
        "rm -rf /",
    ] {
        let verdict = engine.evaluate(&call(command));
        assert!(
            is_hard_rm_block(&verdict),
            "{verdict:?}; command={command:?}"
        );
    }
}

/// The resolved words themselves are checked by the rm-root row, not only by
/// the sibling rm rows: a variable bound to a root spelling keeps that row.
#[test]
fn r39_a_variable_bound_to_a_root_spelling_keeps_the_rm_root_row() {
    let engine = HeuristicEngine::new();
    for value in ["/", "/.", "//", "/./"] {
        let command = format!("S={value} && rm -rf $S; ls / > /tmp/mwmarker/out");
        let verdict = engine.evaluate(&call(&command));
        assert!(
            matches!(&verdict, HeuristicVerdict::Block(reason) if reason.starts_with("rm_rf_root")),
            "{verdict:?}; command={command:?}"
        );
    }
}
