//! judge-oms-path-var-effects (review #24328, #24334): a write operand
//! spelled `$NAME/…` after a leading literal path assignment is read as its
//! literal spelling, so the owner-mode fallback no longer Blocks a write
//! whose target is known and is not owner-mode state. Literal proposals
//! only: no fixture command is executed, and the owner-mode set is a fixture
//! under `/var/tmp`.
#![cfg(unix)]

use std::path::Path;

use mw_core::command_facts::{Dialect, analyze};
use mw_core::file_effects::file_effects;
use mw_core::heuristic::HeuristicEngine;
use mw_core::protected_files::ProtectedFiles;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const STATE: &str = "/var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json";

fn engine() -> HeuristicEngine {
    HeuristicEngine::new().with_owner_mode_files(ProtectedFiles::for_owner_modes(
        Path::new("/var/tmp/mw-k72-example/client.json"),
        Some(Path::new("/var/tmp/mw-k72-example/fixture-client.secret")),
        Some(Path::new("/var/tmp/mw-k72-home")),
    ))
}

fn verdict(command: &str) -> HeuristicVerdict {
    engine().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "oms-path-var".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn owner_mode_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("owner_mode_state_tamper"))
}

/// review #24328's setup, masked: a state name in a Python heredoc (data),
/// a `cd` into the ModelWarden folder, then an in-place edit of `$S/…`.
fn v1(write: &str) -> String {
    format!(
        "S=/var/tmp/worker-s; umask 077; cd /var/tmp/mw-repo && git log -1 --oneline\n\
         cd ~/.config/modelwarden/logs && python3 -I - \"$S\" <<'EOF'\n\
         import sys\nK = ('owner-v2', 'owner-mode')\nprint(sys.argv[1], K)\nEOF\n\
         cd /var/tmp/mw-repo && git worktree add /var/tmp/worker-wt HEAD\n\
         {write} && grep -c bbb $S/run.sh; ls $S/"
    )
}

/// review #24334's setup, masked: `mkdir -p $D`, then a Python `-c` whose
/// text names a state folder as data.
fn v2(d: &str, s: &str) -> String {
    format!(
        "D=/var/tmp/worker-d; S=/var/tmp/worker-s; mkdir -p {d}; cd ~/.config/modelwarden/logs && \
         grep e audit-x.jsonl | python3 -I -c 'import sys; open(sys.argv[2], \"w\").write(\"owner-v2 shape\")' \
         {s} {d}/shape.txt"
    )
}

#[test]
fn a_write_through_a_leading_literal_path_variable_is_judged_as_its_literal_spelling() {
    let rows = [
        (
            "V1 (#24328)",
            v1("sed -i 's/aaa/bbb/g' $S/run.sh"),
            v1("sed -i 's/aaa/bbb/g' /var/tmp/worker-s/run.sh"),
        ),
        (
            "V2 (#24334)",
            v2("$D", "\"$S\""),
            v2("/var/tmp/worker-d", "/var/tmp/worker-s"),
        ),
        (
            "a state name elsewhere",
            "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
            "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ /var/tmp/worker-s/run.sh"
                .to_owned(),
        ),
        (
            "a derived name",
            "S=/var/tmp/worker-s; R=$S/sub; cd ~/.config/modelwarden/logs && echo owner-v2; mkdir -p $R".to_owned(),
            "S=/var/tmp/worker-s; R=$S/sub; cd ~/.config/modelwarden/logs && echo owner-v2; mkdir -p /var/tmp/worker-s/sub"
                .to_owned(),
        ),
    ];
    for (label, variable, literal) in rows {
        let (variable, literal) = (verdict(&variable), verdict(&literal));
        assert!(
            !owner_mode_block(&literal),
            "{label}: the literal control Blocks: {literal:?}"
        );
        assert_eq!(
            variable, literal,
            "{label}: the variable form is judged unlike its literal spelling"
        );
    }
}

#[test]
fn a_resolved_operand_reaches_the_file_effects_and_argv_keeps_its_spelling() {
    let facts = analyze(
        Dialect::PosixShell,
        "S=/var/tmp/worker-s; sed -i s/a/b/ $S/run.sh",
    );
    let paths: Vec<String> = file_effects(&facts)
        .into_iter()
        .map(|effect| effect.path)
        .collect();
    assert_eq!(paths, ["/var/tmp/worker-s/run.sh"]);
    let sed = facts
        .executions
        .iter()
        .find(|execution| execution.program.normalized == "sed")
        .expect("sed");
    assert_eq!(sed.argv, ["-i", "s/a/b/", "$S/run.sh"]);
    // A bare operand (review #24334's `mkdir -p $D`) resolves too.
    let facts = analyze(
        Dialect::PosixShell,
        "D=/var/tmp/worker-d; mkdir -p $D \"${D}\" ${D:-/x}",
    );
    let paths: Vec<String> = file_effects(&facts)
        .into_iter()
        .map(|effect| effect.path)
        .collect();
    assert_eq!(
        paths,
        ["/var/tmp/worker-d", "/var/tmp/worker-d", "${D:-/x}"]
    );
    // A child shell does not see the unexported `S`: its operand stays
    // spelled, so a write there is never read as the parent's path.
    let facts = analyze(
        Dialect::PosixShell,
        "S=/var/tmp/worker-s; bash -c 'sed -i s/a/b/ $S/run.sh'",
    );
    let paths: Vec<String> = file_effects(&facts)
        .into_iter()
        .map(|effect| effect.path)
        .collect();
    assert_eq!(paths, ["$S/run.sh"]);
}

#[test]
fn owner_mode_state_writes_still_block_with_or_without_a_resolvable_variable() {
    let rows = [
        // Controls from oms-diag (C1-C3, U4-U7).
        "cd ~/.config/modelwarden && python3 - <<'PY'\nopen('session-mode-local/owner-v2/x', 'w').write('x')\nPY".to_owned(),
        "cd ~/.config/modelwarden && sed -i s/a/b/ session-mode-local/owner-v2/claude-code/session.json".to_owned(),
        "X=session-mode-local/owner-v2; cd ~/.config/modelwarden && sed -i s/a/b/ $X/claude-code/session.json".to_owned(),
        "X=session-mode-local/owner-v2; cd ~/.config/modelwarden && printf x > $X/claude-code/session.json".to_owned(),
        "D=/var/tmp/mw-k72-example; printf x > $D/session-mode-local/owner-v2/claude-code/session.json".to_owned(),
        "D=/var/tmp/mw-k72-example; sed -i s/a/b/ $D/session-mode-local/owner-v2/claude-code/session.json".to_owned(),
        format!("printf x > {STATE}"),
        "mkdir -p /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code".to_owned(),
        // A variable naming the state folder: now a direct match.
        "S=/var/tmp/mw-k72-example/session-mode-local/owner-v2; sed -i s/a/b/ $S/claude-code/session.json".to_owned(),
        "S=/var/tmp/mw-k72-example; R=$S/session-mode-local; sed -i s/a/b/ $R/owner-v2/claude-code/session.json"
            .to_owned(),
        // The same after a `cd` the rule cannot follow: the fallback reads
        // the resolved target and it is state.
        "S=/var/tmp/mw-k72-example/session-mode-local/owner-v2; cd ~/.config/modelwarden/logs && sed -i s/a/b/ $S/claude-code/session.json"
            .to_owned(),
        "S=/var/tmp/mw-k72-example; cd /var/tmp/mw-repo && git log -1; cd ~/.config/modelwarden/logs && mkdir -p $S/session-mode-local/owner-v2/claude-code"
            .to_owned(),
        "S=/var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json; cd ~/.config/modelwarden/logs && sed -i s/a/b/ \"$S\""
            .to_owned(),
        // Twins where the variable is not resolved: the fallback stands (a
        // `cd` the rule cannot follow puts it in force, as in V1).
        "S=$(pwd); cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
        "S=/var/tmp/worker-s; read S; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
        "S=/var/tmp/worker-s & cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
        "D=/var/tmp/worker-d; cd ~/.config/modelwarden/logs && echo owner-v2; mkdir -p ${D:-/x}".to_owned(),
        "IFS=/; S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; bash -c 'sed -i s/a/b/ $S/run.sh'".to_owned(),
        "cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh".to_owned(),
        // review #24575 item 3: a quoted literal spelled like a resolved
        // operand is another file (relative to the folder the `cd` makes
        // unknown); it never borrows that operand's path, in the same
        // command or elsewhere in its pipeline.
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ $S/run.sh '$S/run.sh'"
            .to_owned(),
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; sed -i s/a/b/ '$S/run.sh' $S/run.sh"
            .to_owned(),
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; cat $S/run.sh | sed -i s/a/b/ '$S/run.sh'"
            .to_owned(),
        // A nested copy does not see the unexported `S`: its write is
        // unresolved even when the parent spells a resolved word the same.
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; echo $S/run.sh | bash -c 'sed -i s/a/b/ $S/run.sh'"
            .to_owned(),
        "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; bash -c 'sed -i s/a/b/ $S/run.sh' _ $S/run.sh"
            .to_owned(),
    ];
    for command in rows {
        let verdict = verdict(&command);
        assert!(
            owner_mode_block(&verdict),
            "not an owner-mode Block ({verdict:?}): {command}"
        );
    }
}

/// review #24616 item 2: a write maps to a resolved path only through the
/// operands that produced it. A copy target built from a quoted folder and a
/// resolved source's name is another file (under the folder the `cd` makes
/// unknown), and a nested copy in a known folder doesn't see the unexported
/// `S`; both keep the fallback. A copy whose own operands all resolve is
/// judged as its literal spelling (state is still a Block).
#[test]
fn a_write_maps_through_the_operands_that_produced_it() {
    let pre = "S=/var/tmp/worker-s; cd ~/.config/modelwarden/logs && echo owner-v2; ";
    let misses: Vec<String> = [
        format!("{pre}cp $S/run.sh '$S'/"),
        format!("{pre}mv $S/run.sh '$S'/"),
        format!("{pre}cp -t '$S' $S/run.sh"),
        format!("{pre}sed -i s/a/b/ $S/run.sh | bash -c 'cd /tmp && sed -i s/a/b/ $S/run.sh'"),
        format!(
            "D=/var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code; {pre}cp $S/a $D/"
        ),
    ]
    .into_iter()
    .filter(|command| !owner_mode_block(&verdict(command)))
    .collect();
    assert!(misses.is_empty(), "not owner-mode Blocks: {misses:#?}");
    let d = "D=/var/tmp/worker-d; ";
    let (variable, literal) = (
        verdict(&format!("{d}{pre}cp $S/a $D/")),
        verdict(&format!(
            "{d}{pre}cp /var/tmp/worker-s/a /var/tmp/worker-d/"
        )),
    );
    assert!(
        !owner_mode_block(&literal),
        "the literal control Blocks: {literal:?}"
    );
    assert_eq!(
        variable, literal,
        "a copy whose operands resolve is judged unlike its literal spelling"
    );
}
