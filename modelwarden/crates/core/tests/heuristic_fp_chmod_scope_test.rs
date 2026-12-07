//! FP regressions for the two `chmod` scope gaps (Reviewer, 2026-10-25/26).
//!
//! The built-in `chmod_suid` row's regex (`\b0*[2-7]\d{3}\b`) runs over the
//! whole command text, so a year (`2026`) or an issue number (`#2802`)
//! anywhere in it matches. `HeuristicEngine::chmod_match_outside_modes` drops
//! that match only when the facts prove no `chmod` execution's mode words
//! hold a setuid mode. When that proof cannot be built, the whole-text match
//! stays and a plain `chmod +x` / `chmod 700` is hard-blocked.
//!
//! - FP 72c3b8b1: a leading literal `cd DIR &&` stopped the file's path
//!   variable from becoming a literal-scope binding, so the operand proof was
//!   lost. An `&&`-chain link now binds for uses later in its own chain, up to
//!   the chain's end and its first `||`; nothing about `cd` is special.
//! - FP ba363f3a (Reviewer): a shell whose script operand the facts cannot
//!   resolve leaves the facts Partial, and the only Partial proof these rows
//!   accept is now an R8 `env` gap certificate or a script word that is a
//!   fixed `$NAME/…` absolute path.
//!
//! Every string here is inert data. Nothing is executed and no provider is
//! contacted: each test builds a `ToolCall` and asks the engine.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

/// The live call shape the findings were scored with (`anthropic` / `Bash`).
fn call(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "fp-chmod-scope-gaps".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({"command": command}),
        index: None,
    }
}

fn row_block(verdict: &HeuristicVerdict, row: &str) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason)
        if reason == row || reason.starts_with(&format!("{row} [")))
}

/// The row's whole-text match must be gone: a plain mode is not a setuid one.
fn assert_suid_row_clear(engine: &HeuristicEngine, label: &str, command: &str) {
    let verdict = engine.evaluate(&call(command));
    assert!(
        !row_block(&verdict, "chmod_suid"),
        "{label}: a plain chmod mode must not be blocked as chmod_suid\n{command}\n{verdict:?}"
    );
}

fn assert_row_block(engine: &HeuristicEngine, label: &str, command: &str, row: &str) {
    let verdict = engine.evaluate(&call(command));
    assert!(
        row_block(&verdict, row),
        "{label}: expected a {row} hard block\n{command}\n{verdict:?}"
    );
}

/// Fail closed: a mode the facts cannot see must still be reviewed or
/// blocked, never silently allowed.
fn assert_not_allowed(engine: &HeuristicEngine, label: &str, command: &str) {
    let verdict = engine.evaluate(&call(command));
    assert_ne!(
        verdict,
        HeuristicVerdict::Allow,
        "{label}: an unscoped chmod mode must not be allowed\n{command}"
    );
}

// ---------------------------------------------------------------------------
// FP 72c3b8b1: an `&&`-chain binding
// ---------------------------------------------------------------------------

/// The blocked shape. The live text ran this from an evidence folder; the
/// directory is irrelevant to the finding (any literal absolute path
/// reproduces it), so the regression uses the reserved fixture directory.
const F1_LEADING_CD: &str = r#"cd /srv/example && N=restart59 && sed -e 's\|(2026-10-24)\|x\|' in.sh > $N/run.sh && chmod +x $N/run.sh"#;

/// The same text without the leading `cd`, which always passed.
const F4_NO_CD: &str =
    r#"N=restart59 && sed -e 's\|(2026-10-24)\|x\|' in.sh > $N/run.sh && chmod +x $N/run.sh"#;

#[test]
fn fp_72c3b8b1_a_leading_literal_cd_does_not_void_the_operand_scope() {
    let engine = HeuristicEngine::new();
    assert_suid_row_clear(&engine, "f1 with a leading cd", F1_LEADING_CD);
}

/// The rule is the `&&` chain, not `cd`: the same binding reaches the same
/// use whatever runs first, including a directory from an expansion and a
/// `pushd`. A relative value with `+x` is no setuid mode wherever it resolves.
#[test]
fn fp_72c3b8b1_the_chain_rule_is_not_a_cd_rule() {
    let engine = HeuristicEngine::new();
    for (label, command) in [
        (
            "a cd whose directory is an expansion",
            r#"cd "$D" && N=x && chmod +x $N # 2026"#,
        ),
        (
            "pushd instead of cd",
            r#"pushd /srv && N=x && chmod +x $N # 2026"#,
        ),
        (
            "plain cd",
            r#"cd /srv/example && N=x && chmod +x $N # 2026"#,
        ),
    ] {
        assert_suid_row_clear(&engine, label, command);
    }
}

#[test]
fn fp_72c3b8b1_shapes_that_already_passed_stay_clear() {
    let engine = HeuristicEngine::new();
    for (label, command) in [
        ("f4 no cd", F4_NO_CD),
        (
            "f2 mkdir before the sed",
            r#"N=restart59 && mkdir -p $N && sed -e 's\|(2026-10-24)\|x\|' in.sh > $N/run.sh && chmod +x $N/run.sh"#,
        ),
        (
            "f3 cp into the directory before the sed",
            r#"N=restart59 && cp a/post.py a/update.py $N/ && sed -e 's\|(2026-10-24)\|x\|' in.sh > $N/run.sh && chmod +x $N/run.sh"#,
        ),
        (
            "c2 one binding, year in its value",
            r#"N=restart59-20261025-worker && chmod +x $N/run.sh"#,
        ),
    ] {
        assert_suid_row_clear(&engine, label, command);
    }
}

/// A chain binding stops at its chain, and a `||` before it in the chain
/// means the use may run without it. These keep the verdicts they had before
/// the chain rule, so the rule only adds proofs.
#[test]
fn fp_72c3b8b1_a_chain_binding_does_not_reach_past_its_chain() {
    let engine = HeuristicEngine::new();
    assert_row_block(
        &engine,
        "a use after the chain ends",
        r#"cd /x && N=v; chmod +x $N # 2026"#,
        "chmod_suid",
    );
    assert_row_block(
        &engine,
        "a use after the chain's first ||",
        r#"true || N=v && chmod +x $N # 2026"#,
        "chmod_suid",
    );
    // The first use is inside the chain and the second is not, so the text's
    // own match stays: the proof is never wider than its reach.
    assert_row_block(
        &engine,
        "one use inside the chain, one outside",
        r#"cd /x && N=v && chmod +x $N; chmod +x $N # 2026"#,
        "chmod_suid",
    );
    assert_not_allowed(
        &engine,
        "shell-managed PWD as the operand",
        r#"cd /srv && chmod +x $PWD/run.sh # 2026"#,
    );
    assert_not_allowed(
        &engine,
        "a binding from a command substitution",
        r#"cd /srv/example && N=$(cat f) && chmod +x $N # 2026"#,
    );
}

#[test]
fn fp_72c3b8b1_a_real_setuid_mode_after_a_cd_stays_blocked() {
    let engine = HeuristicEngine::new();
    assert_row_block(
        &engine,
        "numeric setuid mode",
        r#"cd /srv/example && N=tool && chmod 4755 $N"#,
        "chmod_suid",
    );
    assert_row_block(
        &engine,
        "symbolic setuid mode",
        r#"cd /srv/example && chmod u+s /srv/example/tool"#,
        "chmod_symbolic_suid",
    );
    // c7 control: no cd at all.
    assert_row_block(
        &engine,
        "c7 symbolic setuid control",
        r#"chmod u+s /var/tmp/mwfp/tool"#,
        "chmod_symbolic_suid",
    );
}

// ---------------------------------------------------------------------------
// FP ba363f3a (Reviewer): a shell whose script operand the facts cannot resolve
// ---------------------------------------------------------------------------

/// reviewer's command text with the two machine paths replaced by marker paths
/// (`/var/tmp/mwfp/evidence`, `/var/tmp/mwfp/repo`); everything else, down to
/// `#2802`, the 2026 dates and the sed expressions, is the live text. It is
/// inert data: this test never runs it.
const CHMOD_SCOPE_MARKER_PATHS: &str = r#"P=/var/tmp/mwfp/evidence; cat >> $P/REVIEW.md <<'EOF'

## la-v21 inventory, cleanup step 2 (2026-10-26 ~12:40Z, Reviewer; for reviewer's review)

- la-v21 (phase 00 only, unlicensed) ran 12:2x–12:31Z and is deallocated. Its inventory (script `c391803f`, Reviewer-approved
  step 1, #2802): 7 of the 51 candidates exist, **all eligible**, owner `mwqual`, 67.9 GB; no unknown run roots, no
  namespace blockers, nothing preserved under a candidate. `/` 30.8 GB free of 125.7. la-v12, la-v13 and la-v15's dev
  target have no build output left.
- **Step 2:** `reclaim_builds.py` `MANIFEST` gains exactly those 7 literal paths, after the 15 from la-v12:
  `la-v14/ws/cargo-target` (20.6 GB), `la-v14/…/modelwarden/target` (1.5), `la-v15/…/modelwarden/target` (1.5),
  `la-v17/ws/cargo-target` (20.6), `la-v17/…/modelwarden/target` (1.5), `la-v18/ws/cargo-target` (20.8),
  `la-v18/…/modelwarden/target` (1.5). The per-path re-checks just before each `rm` and the one removal shape are
  unchanged. The static test now pins `MANIFEST[:15]` to la-v12's existing list and `MANIFEST[15:]` to la-v21's (with
  its script hash, all eligible, no blockers or unknown roots).
- New pin `reclaim_builds.py` `a974aa8d…`; `check_pins()` 17 OK; offline suites all OK.
- **Then la-v22:** phases 00-03 + 11 on reviewer's landed `30737e8e`; phase 00 removes the 7 paths (expected free about 98 GB).
EOF
S=$(git -C /var/tmp/mwfp/repo rev-parse 30737e8e); mkdir -p $P/dispatch-la-v22 && sed -e 's/la-v20/la-v22/g' -e "s/0456ec09b61c06e12541288970bf99a999e7b014/$S/g" -e "s|^# Reviewer la-v22 (la-v19 stopped in prepare on a stale helper pin, REVIEW.md): native Linux ARM64 run of reviewer's private-group ancestor fix|# Reviewer la-v22 (after la-v20's disk floor and la-v21's inventory; cleanup step 2 in REVIEW.md): native Linux ARM64 run of reviewer's landed private-group ancestor fix|" $P/dispatch-la-v20/launch.sh > $P/dispatch-la-v22/launch.sh && chmod 700 $P/dispatch-la-v22/launch.sh && bash -n $P/dispatch-la-v22/launch.sh && diff $P/dispatch-la-v20/launch.sh $P/dispatch-la-v22/launch.sh"#;

/// The minimal reproduction from the bisect (`bisect3-results.json`, variant
/// `b_minimal_repro`): a leading path binding, a heredoc holding `#2802`, one
/// later plain assignment, then `chmod 700` on an unresolved operand and
/// `bash -n` on the same unresolved path.
const B_MINIMAL: &str = "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 700 $P/x && bash -n $P/x";

#[test]
fn fp_ba363f3a_the_minimal_reproduction_is_not_a_setuid_chmod() {
    let engine = HeuristicEngine::new();
    assert_suid_row_clear(&engine, "b minimal reproduction", B_MINIMAL);
}

#[test]
fn fp_ba363f3a_command_is_not_a_setuid_chmod() {
    let engine = HeuristicEngine::new();
    assert_suid_row_clear(
        &engine,
        "reviewer's ba363f3a text",
        CHMOD_SCOPE_MARKER_PATHS,
    );
}

/// The other blocked variants of the same shape: a literal operand for
/// `chmod` (d), an `echo` instead of the heredoc (f), `bash -n` before the
/// chmod (g) and `;` instead of `&&` (h). The three that already passed (a, c,
/// e) are kept as guards on the shape.
#[test]
fn fp_ba363f3a_the_blocked_variants_are_clear_and_the_passing_ones_stay_clear() {
    let engine = HeuristicEngine::new();
    for (label, command) in [
        ("b: minimal reproduction", B_MINIMAL),
        (
            "d: literal chmod operand",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 700 /var/tmp/mwfp/x && bash -n $P/x",
        ),
        (
            "f: echo instead of the heredoc",
            "P=/var/tmp/mwfp; echo \"see #2802\"; S=abc; chmod 700 $P/x && bash -n $P/x",
        ),
        (
            "g: bash -n before the chmod",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; bash -n $P/x; chmod 700 $P/x",
        ),
        (
            "h: ; instead of &&",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 700 $P/x; bash -n $P/x",
        ),
        (
            "a: no later assignment (already passed)",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nchmod 700 $P/x && bash -n $P/x",
        ),
        (
            "c: literal bash operand (already passed)",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 700 $P/x && bash -n /var/tmp/mwfp/x",
        ),
        (
            "e: no shell at all (already passed)",
            "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 700 $P/x && cat $P/x",
        ),
    ] {
        assert_suid_row_clear(&engine, label, command);
    }
}

/// Real modes in the same shape still block: the proof may only drop a match
/// that the facts can show is not a mode word.
#[test]
fn fp_ba363f3a_real_setuid_modes_in_the_same_shape_stay_blocked() {
    let engine = HeuristicEngine::new();
    assert_row_block(
        &engine,
        "numeric setuid mode",
        "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod 4755 $P/x && bash -n $P/x",
        "chmod_suid",
    );
    assert_row_block(
        &engine,
        "symbolic setgid mode",
        "P=/var/tmp/mwfp; cat >> $P/R.md <<'EOF'\nsee #2802\nEOF\nS=abc; chmod g+s $P/x && bash -n $P/x",
        "chmod_symbolic_suid",
    );
}

/// A mode read from a file is unknown to the facts, so the row keeps its
/// review: it may not become an allow.
#[test]
fn fp_ba363f3a_a_mode_from_an_unknown_value_is_not_allowed() {
    let engine = HeuristicEngine::new();
    assert_not_allowed(
        &engine,
        "mode read from a file",
        "M=$(cat /var/tmp/mwfp/mode); chmod $M $P/x # 2802",
    );
}

/// The Partial-facts script-word certificate is narrow (lead review 2026-10-26):
/// a script word that is not a fixed absolute path keeps the whole-text match,
/// because an unknown word could be `-c` and hide the `chmod` from the mention
/// count.
#[test]
fn fp_ba363f3a_an_unfixed_script_word_keeps_the_match() {
    let engine = HeuristicEngine::new();
    assert_not_allowed(
        &engine,
        "an unresolved word that could be -c",
        "P=/var/tmp/mwfp; S=abc; bash $X 'ch''mod 4755 /x'; chmod 700 $P/y # 2802",
    );
    assert_not_allowed(
        &engine,
        "a word bound to a command substitution",
        "P=/var/tmp/mwfp; S=abc; P2=$(cat f); bash -n $P2/x; chmod 700 $P/y # 2802",
    );
    assert_not_allowed(
        &engine,
        "a word bound to a relative value",
        "P=-c; S=abc; bash $P/x; chmod 700 /var/tmp/mwfp/y # 2802",
    );
    // A `-c` carrier reads a command string, not a script file, so its word is
    // never the certificate's script operand.
    assert_not_allowed(
        &engine,
        "a command string rather than a script file",
        "P=/var/tmp/mwfp; S=abc; bash -c $P/x; chmod 700 $P/y # 2802",
    );
    assert_not_allowed(
        &engine,
        "a combined short option that names -c",
        "P=/var/tmp/mwfp; S=abc; bash -ec $P/x; chmod 700 $P/y # 2802",
    );
    // reviewer's pin (#3012): a text that sets IFS gets no literal scope at all,
    // so word splitting can never widen the certificate.
    assert_not_allowed(
        &engine,
        "IFS changes how the script word splits",
        "P=/var/tmp/mwfp; S=abc; IFS=/; bash $P/x; chmod 700 $P/y # 2802",
    );
}
