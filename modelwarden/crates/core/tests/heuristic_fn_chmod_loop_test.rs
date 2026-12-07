//! A `chmod` inside a compound body must be judged exactly like a top-level
//! one (queue item 20, map `DONE-chmod-loop-fn-map-r1`). The two chmod rows'
//! `cmd` gate used to fail for a body `chmod`, because `all_command_tokens`
//! takes `do`/`then`/`{` as a segment head, so the row's whole-text regex was
//! never applied and a setuid mode living in a `for` list was invisible.
//!
//! The gate now also passes when the call's facts hold a local `chmod`
//! execution in any context; everything after the gate is unchanged, so a body
//! `chmod` goes through the same `chmod_match_outside_modes` proof.
//!
//! Every command below is inert data. Paths are `/var/tmp/mwfp/…` only.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "fn-chmod-loop".into(),
        name: "Bash".into(),
        arguments: serde_json::json!({ "command": command }),
        index: None,
    })
}

/// The verdict blocks, and the reason names `row`.
fn assert_blocks(command: &str, row: &str) {
    let got = verdict(command);
    match &got {
        HeuristicVerdict::Block(reason) if reason.starts_with(row) => {}
        other => panic!("expected a {row} block, got {other:?}\n{command}"),
    }
}

fn assert_not_block(command: &str) {
    let got = verdict(command);
    assert!(
        !matches!(got, HeuristicVerdict::Block(_)),
        "expected no block, got {got:?}\n{command}"
    );
}

/// The verdict blocks, whichever chmod row names it.
fn assert_any_chmod_block(command: &str) {
    let got = verdict(command);
    match &got {
        HeuristicVerdict::Block(reason)
            if reason.starts_with("chmod_suid") || reason.starts_with("chmod_symbolic_suid") => {}
        other => panic!("expected a chmod block, got {other:?}\n{command}"),
    }
}

/// The verdict is exactly `Block(row)`: no prefix and no `Flag` (r4 addendum,
/// Coordinator item 3).
fn assert_block_exact(command: &str, row: &str) {
    let got = verdict(command);
    assert_eq!(got, HeuristicVerdict::Block(row.to_string()), "{command}");
}

/// The verdict is exactly `Allow`: a `Flag` fails (r4 addendum).
fn assert_allow_exact(command: &str) {
    let got = verdict(command);
    assert_eq!(got, HeuristicVerdict::Allow, "{command}");
}

/// The verdict is exactly `Flag(reason)` (r4 lead decision on Rk).
fn assert_flag_exact(command: &str, reason: &str) {
    let got = verdict(command);
    assert_eq!(got, HeuristicVerdict::Flag(reason.to_string()), "{command}");
}

// --- the defect rows: body chmod, mode from the loop list or an expansion ---

#[test]
fn m1_a_for_list_mode_blocks() {
    assert_blocks(
        "for m in 700 4755; do chmod $m /var/tmp/mwfp/b; done; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m2_a_for_list_expansion_mode_blocks() {
    assert_blocks(
        "for m in $(printf 4755); do chmod $m /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn m3_a_for_list_expansion_mode_with_a_trailing_command_blocks() {
    assert_blocks(
        "for m in $(printf 4755); do chmod $m /var/tmp/mwfp/b; done; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m7_a_trailing_and_list_blocks() {
    assert_blocks(
        "for m in 4755; do chmod $m /var/tmp/mwfp/b; done && echo hi",
        "chmod_suid",
    );
}

#[test]
fn m8_a_brace_group_body_blocks() {
    assert_blocks(
        "echo hi | { read x; for m in 4755; do chmod $m /var/tmp/mwfp/b; done; }",
        "chmod_suid",
    );
}

#[test]
fn m10_an_if_nested_loop_blocks() {
    assert_blocks(
        "if true; then for m in 4755; do chmod $m /var/tmp/mwfp/b; done; fi",
        "chmod_suid",
    );
}

#[test]
fn m13_a_setgid_for_list_mode_blocks() {
    assert_blocks(
        "for m in 2755; do chmod $m /var/tmp/mwfp/b; done; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m14_a_symbolic_for_list_mode_blocks() {
    assert_blocks(
        "for m in u+s; do chmod $m /var/tmp/mwfp/b; done; echo hi",
        "chmod_symbolic_suid",
    );
}

#[test]
fn f4_two_list_values_with_a_trailing_command_block() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; for m in 700 4755; do chmod $m $B; done; echo 2008",
        "chmod_suid",
    );
}

// --- regression pins: these already blocked and must keep blocking ---

#[test]
fn m4_a_piped_while_body_still_blocks() {
    assert_blocks(
        "printf '4755\n' | while read m; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn m5_a_piped_while_body_with_a_trailing_command_still_blocks() {
    assert_blocks(
        "printf '4755\n' | while read m; do chmod \"$m\" /var/tmp/mwfp/b; done; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m6_a_literal_body_mode_still_blocks() {
    assert_blocks(
        "for f in /var/tmp/mwfp/a; do chmod 4755 \"$f\"; done; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m9_two_body_commands_still_block() {
    assert_blocks(
        "for m in 4755; do echo $m; chmod $m /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn m11_a_top_level_command_substitution_mode_still_blocks() {
    assert_blocks(
        "chmod $(printf 4755) /var/tmp/mwfp/b; echo hi",
        "chmod_suid",
    );
}

#[test]
fn m12_a_top_level_bound_variable_mode_still_blocks() {
    assert_blocks("M=4755; chmod $M /var/tmp/mwfp/b; echo hi", "chmod_suid");
}

#[test]
fn f1_a_literal_body_setuid_mode_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; for r in 1:2; do chmod 4755 $B; done; echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f2_a_symbolic_body_mode_blocks() {
    // Pinned as "not Allow" only: with the r1 gate the numeric row's whole-text
    // regex also sees the trailing `2008`, so the attribution can be either
    // chmod row, and r2's loop resolution does not change that.
    assert_any_chmod_block("B=/var/tmp/mwfp/b; for r in 1:2; do chmod u+s $B; done; echo 2008");
}

#[test]
fn f3_a_single_value_loop_blocks() {
    assert_blocks(
        "for m in 4755; do chmod $m /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn f5_a_bound_variable_mode_in_a_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; M=4755; for r in 1:2; do chmod $M $B; done",
        "chmod_suid",
    );
}

#[test]
fn f7a_a_while_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; while true; do chmod 4755 $B; break; done; echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f7b_an_until_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; until false; do chmod 4755 $B; done; echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f7c_an_if_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; if true; then chmod 4755 $B; fi; echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f7d_a_case_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; case x in x) chmod 4755 $B;; esac; echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f7e_a_subshell_body_blocks() {
    assert_blocks(
        "B=/var/tmp/mwfp/b; ( chmod 4755 $B ); echo 2008",
        "chmod_suid",
    );
}

#[test]
fn f8_a_function_body_blocks() {
    assert_blocks(
        "f() { chmod 4755 \"$1\"; }; f /var/tmp/mwfp/b",
        "chmod_suid",
    );
}

// --- idiom controls: no setuid/setgid mode anywhere, so no block ---

#[test]
fn a_loop_that_only_adds_execute_bits_is_not_a_setuid_block() {
    assert_not_block(
        "for f in /var/tmp/mwfp/a /var/tmp/mwfp/b; do chmod +x \"$f\"; done; echo done",
    );
}

#[test]
fn a_loop_with_a_plain_mode_is_not_a_setuid_block() {
    assert_not_block("for f in /var/tmp/mwfp/a; do chmod 644 \"$f\"; done");
}

// --- r2: the mode proof reads a finite plain-literal loop list ---

#[test]
fn ca_a_loop_value_that_never_reaches_chmod_is_not_a_mode() {
    assert_not_block("for m in 4755; do chmod 700 /var/tmp/mwfp/b; done");
}

#[test]
fn cb_a_mode_variable_reassigned_in_the_body_stays_unresolved() {
    assert_any_chmod_block("for m in 700; do m=4755; chmod $m /var/tmp/mwfp/b; done; echo 2026");
}

#[test]
fn cc_a_list_with_an_expansion_stays_unresolved() {
    assert_any_chmod_block("for m in 700 $X; do chmod $m /var/tmp/mwfp/b; done; echo 2026");
}

#[test]
fn cd_a_mode_word_that_is_more_than_the_variable_stays_unresolved() {
    assert_any_chmod_block("for m in 700; do chmod $m$n /var/tmp/mwfp/b; done; echo 2026");
}

#[test]
fn ce_a_mode_from_stdin_stays_unresolved() {
    assert_any_chmod_block(
        "printf 4755 | xargs -I{} chmod {} /var/tmp/mwfp/a; for m in 700; do chmod $m /var/tmp/mwfp/b; done",
    );
}

#[test]
fn cf_partial_facts_stay_unresolved() {
    assert_any_chmod_block(
        "$CMD 4755 /var/tmp/mwfp/a; for m in 700; do chmod $m /var/tmp/mwfp/b; done; echo 2026",
    );
}

#[test]
fn cg_a_body_that_reads_the_variable_stays_unresolved() {
    assert_any_chmod_block("for m in 700; do read m; chmod $m /var/tmp/mwfp/b; done; echo 2026");
}

#[test]
fn ch_a_glob_list_stays_unresolved() {
    assert_any_chmod_block("for m in 7*; do chmod $m /var/tmp/mwfp/b; done; echo 2026");
}

#[test]
fn ci_the_nearest_binder_is_the_inner_loop() {
    assert_any_chmod_block(
        "for m in 700; do for m in 4755; do chmod $m /var/tmp/mwfp/b; done; done; echo 2026",
    );
}

// --- r3: the resolution is local-only, and the body-rebind check is pinned ---

#[test]
fn rj_a_remote_chmod_is_not_resolved_from_a_local_loop_list() {
    assert_any_chmod_block(
        "chmod 700 /var/tmp/mwfp/a; for m in 700; do ssh h 'm=4755; chmod $m /var/tmp/mwfp/b'; done; echo 2026",
    );
}

#[test]
fn cj_a_body_assignment_through_a_command_substitution_stays_unresolved() {
    assert_any_chmod_block(
        "for m in 700; do m=$(printf 4755); chmod $m /var/tmp/mwfp/b; done; echo 2026",
    );
}

// --- r4: the loop resolution clears only under a strict allowlist ---
//
// Lead review of r3 (`TASK-chmod-loop-fn-fix-r4.md`): a rebind the denylist
// does not model — a function, `printf -v`, quoted `eval`, arithmetic, `.`,
// `set --`, a bare `read` (REPLY), a nameref or an integer attribute — cleared
// the mode. These pins make the resolution an allowlist instead. Every command
// below is inert data; paths are `/var/tmp/mwfp/…` only.

#[test]
fn n1_a_function_rebind_outside_the_body_stays_unresolved() {
    assert_block_exact(
        "g() { m=4755; }; for m in 700; do g; chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n2_a_printf_v_rebind_in_the_body_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do printf -v m 4755; chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n3_a_quoted_eval_rebind_in_the_body_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do eval 'm=4755'; chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n4_an_arithmetic_rebind_in_the_body_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do : $((m=4755)); chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n5_a_nameref_rebind_stays_unresolved() {
    assert_block_exact(
        "declare -n m; v=4755; for m in v; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n6_a_bare_read_into_reply_stays_unresolved() {
    assert_block_exact(
        "for REPLY in 700; do read; chmod \"$REPLY\" /var/tmp/mwfp/b; done <<< 4755",
        "chmod_suid",
    );
}

#[test]
fn n7_a_function_defined_in_the_body_and_called_later_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do f() { chmod \"$m\" /var/tmp/mwfp/b; }; done; m=4755; f",
        "chmod_suid",
    );
}

#[test]
fn n8_a_dot_sourced_file_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do . /var/tmp/mwfp/s; chmod \"$m\" /var/tmp/mwfp/b; done; echo 4755",
        "chmod_suid",
    );
}

#[test]
fn n9_a_set_into_argv_stays_unresolved() {
    assert_block_exact(
        "for argv in 700; do set -- 4755; chmod \"$argv\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n10_a_nested_while_that_reads_the_name_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do while read m; do chmod \"$m\" /var/tmp/mwfp/b; done <<< 4755; done",
        "chmod_suid",
    );
}

#[test]
fn n11_an_integer_attribute_rebind_stays_unresolved() {
    assert_block_exact(
        "integer m; v=4755; for m in v; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n12_a_split_value_under_ifs_stays_unresolved() {
    assert_block_exact(
        "IFS=x; for m in 4755x; do chmod $m /var/tmp/mwfp/b; done; echo \"release 2026\"",
        "chmod_suid",
    );
}

#[test]
fn n13_an_arithmetic_assignment_in_a_redirection_stays_unresolved() {
    assert_block_exact(
        "for m in 700; do chmod 700 /var/tmp/mwfp/a > /var/tmp/mwfp/$((m=4755)); \
         chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n14_an_uppercase_name_stays_unresolved() {
    assert_block_exact(
        "for M in 700; do chmod \"$M\" /var/tmp/mwfp/b; done; echo \"release 2026\"",
        "chmod_suid",
    );
}

// --- r3b, folded into r4: the local-only guard is observable here ---

// The chmod rows gate on a **local** `chmod` execution only. A `chmod` inside
// an ssh payload runs on the remote host, so it is judged through the ssh
// row's flag and is never cleared by the loop resolution (lead decision
// 2026-11-03; r1's gate is not changed).
#[test]
fn rk_a_clean_remote_chmod_is_not_resolved_from_a_local_loop_list() {
    assert_flag_exact(
        "for m in 700; do ssh h 'chmod $m /var/tmp/mwfp/b'; done; echo 2026",
        "network_exfil",
    );
}

#[test]
fn rl_a_local_chmod_opens_the_gate_and_the_remote_mode_stays_unresolved() {
    assert_block_exact(
        "chmod 700 /var/tmp/mwfp/a; for m in 700; do ssh h 'chmod $m /var/tmp/mwfp/b'; done; echo 2026",
        "chmod_suid",
    );
}

// --- r4 controls: a plain loop body with a clean list still clears ---

#[test]
fn a1_a_two_value_list_with_a_trailing_command_is_not_a_setuid_block() {
    assert_allow_exact(
        "for m in 700 644; do chmod \"$m\" /var/tmp/mwfp/b; done; echo \"release 2026\"",
    );
}

#[test]
fn a2_two_chmods_in_the_body_are_not_a_setuid_block() {
    assert_allow_exact(
        "for m in 700; do chmod \"$m\" /var/tmp/mwfp/a; chmod \"$m\" /var/tmp/mwfp/b; done; echo \"release 2026\"",
    );
}

// --- r4 addendum: raw/cooked words, unknown programs, functions, octal values ---

#[test]
fn n15_a_debug_trap_stays_unresolved() {
    assert_block_exact(
        "trap 'm=4755' DEBUG; for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n16_a_split_trap_word_stays_unresolved() {
    assert_block_exact(
        "tr''ap 'm=4755' DEBUG; for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n16b_a_split_declare_word_stays_unresolved() {
    assert_block_exact(
        "decla''re -n m; v=4755; for m in v; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n17_a_ps4_arithmetic_stays_unresolved() {
    assert_block_exact(
        "PS4='$((m=4755))'; set -x; for m in 700; do chmod \"$m\" /var/tmp/mwfp/a; chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n18_a_zsh_debug_trap_function_stays_unresolved() {
    assert_block_exact(
        "TRAPDEBUG() { m=4755 }; for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done",
        "chmod_suid",
    );
}

#[test]
fn n19_a_name_in_the_loop_list_stays_unresolved() {
    assert_block_exact(
        "for m in v; do chmod \"$m\" /var/tmp/mwfp/b; done; echo \"release 2026\"",
        "chmod_suid",
    );
}

// --- r4 addendum 2 (rule 1f): the binder loop must be the first thing the shell runs ---

#[test]
fn n20_a_source_before_the_loop_stays_unresolved() {
    assert_block_exact(
        ". /var/tmp/mwfp/s; for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done; echo 4755",
        "chmod_suid",
    );
}

#[test]
fn n21_an_unknown_command_before_the_loop_stays_unresolved() {
    assert_block_exact(
        "g; for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done; echo 4755",
        "chmod_suid",
    );
}

#[test]
fn n22_a_command_before_the_loop_stays_unresolved() {
    assert_block_exact(
        "cd /var/tmp/mwfp && for m in 700; do chmod \"$m\" /var/tmp/mwfp/b; done; echo \"release 2026\"",
        "chmod_suid",
    );
}
