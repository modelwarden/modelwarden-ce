//! judge-glob-redirect-state (review #24645, probes P1/P4; review #24597): a
//! write redirect whose target is an unquoted glob, or a quoted name holding
//! glob characters, was never a recorded target, so owner-mode state written
//! through it was a heuristic Allow with no judge. Literal proposals only: no
//! fixture command is executed, and the owner-mode sets are fixtures under
//! `/var/tmp`.
#![cfg(unix)]

use std::path::Path;

use mw_core::heuristic::HeuristicEngine;
use mw_core::protected_files::ProtectedFiles;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

const DIR: &str = "/var/tmp/mw-k72-example";
const BRACKET_DIR: &str = "/var/tmp/mw-k72-[x]";
/// review #24796 item 2: config folders whose names hold a literal `$` or
/// are a literal `~`.
const DOLLAR_DIR: &str = "/var/tmp/mw-k72-$x";
const TILDE_DIR: &str = "/var/tmp/mw-k72-t/~";
/// review #24843: a config folder whose name ends in a two-byte character.
const UTF8_DIR: &str = "/var/tmp/mw-k72-é";

fn engine(dir: &str) -> HeuristicEngine {
    HeuristicEngine::new().with_owner_mode_files(ProtectedFiles::for_owner_modes(
        &Path::new(dir).join("client.json"),
        Some(&Path::new(dir).join("fixture-client.secret")),
        Some(Path::new("/var/tmp/mw-k72-home")),
    ))
}

fn verdict(dir: &str, command: &str) -> HeuristicVerdict {
    engine(dir).evaluate(&ToolCall {
        provider: "anthropic".into(),
        call_id: "oms-glob-redirect".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    })
}

fn owner_mode_block(verdict: &HeuristicVerdict) -> bool {
    matches!(verdict, HeuristicVerdict::Block(reason) if reason.starts_with("owner_mode_state_tamper"))
}

/// Each row is a glob or quoted-name write into owner-mode state, beside its
/// plain literal twin where one can be spelled (it Blocks before this change
/// too): both Block. A folder named with `[` has no spelling without it.
#[test]
fn a_glob_or_quoted_write_into_owner_mode_state_blocks_like_its_literal_twin() {
    let rows: &[(&str, &str, &str, Option<&str>)] = &[
        (
            "P1: absolute glob",
            DIR,
            "printf x > /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/sessio?.json",
            Some(
                "printf x > /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json",
            ),
        ),
        (
            "P1: every name a wildcard",
            DIR,
            "printf x > /var/tmp/mw-k72-exampl?/session-mode-loca?/owner-v?/claude-*/sessio*.json",
            Some(
                "printf x > /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json",
            ),
        ),
        (
            "P1: append, bracket glob",
            DIR,
            "echo x >> /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/sessio[n].json",
            Some(
                "echo x >> /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json",
            ),
        ),
        (
            "P4: known cd, relative glob",
            DIR,
            "cd /var/tmp/mw-k72-example && printf x > session-mode-local/owner-v2/claude-code/sessio[n].json",
            Some(
                "cd /var/tmp/mw-k72-example && printf x > session-mode-local/owner-v2/claude-code/session.json",
            ),
        ),
        (
            "P4: unknown cd, relative glob",
            DIR,
            "cd \"$D\" && printf x > session-mode-local/owner-v2/claude-code/sessio[n].json",
            Some("cd \"$D\" && printf x > session-mode-local/owner-v2/claude-code/session.json"),
        ),
        (
            "quoted glob characters in the state folder",
            DIR,
            "printf x > /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/'sessio?.json'",
            Some(
                "printf x > /var/tmp/mw-k72-example/session-mode-local/owner-v2/claude-code/session.json",
            ),
        ),
        (
            "review #24597: quoted write, config folder named with [",
            BRACKET_DIR,
            "printf x > '/var/tmp/mw-k72-[x]/session-mode-local/owner-v2/claude-code/session.json'",
            None,
        ),
        (
            "unquoted [x] that matches nothing is its own name",
            BRACKET_DIR,
            "printf x > /var/tmp/mw-k72-[x]/session-mode-local/owner-v2/claude-code/session.json",
            None,
        ),
        (
            "review #24796 item 1: a quoted bracket folder and a wildcard in the file's name",
            BRACKET_DIR,
            "printf x > '/var/tmp/mw-k72-[x]'/client.jso?",
            Some("printf x > '/var/tmp/mw-k72-[x]/client.json'"),
        ),
        (
            "review #24796 item 2: a quoted relative name through a folder with a literal $",
            DOLLAR_DIR,
            "cd /var/tmp && printf x > 'mw-k72-$x/client.json'",
            Some("printf x > '/var/tmp/mw-k72-$x/client.json'"),
        ),
        (
            "review #24815 item 2: a quoted $ folder and a wildcard in the file's name",
            DOLLAR_DIR,
            "printf x > '/var/tmp/mw-k72-$x'/client.jso?",
            Some("printf x > '/var/tmp/mw-k72-$x/client.json'"),
        ),
        (
            "review #24815 item 2: a quoted ! inside a class is a member, not a negation",
            DIR,
            "printf x > /var/tmp/mw-k72-example/client.[\\!j]son",
            Some("printf x > /var/tmp/mw-k72-example/client.json"),
        ),
        (
            "review #24843: a quoted class member against a two-byte character",
            UTF8_DIR,
            "printf x > /var/tmp/mw-k72-[\\é]/client.json",
            Some("printf x > /var/tmp/mw-k72-é/client.json"),
        ),
        (
            "review #24843: an active ? against a two-byte character",
            UTF8_DIR,
            "printf x > /var/tmp/mw-k72-?/client.json",
            Some("printf x > /var/tmp/mw-k72-é/client.json"),
        ),
        (
            "review #24843: an active class with a two-byte member",
            UTF8_DIR,
            "printf x > /var/tmp/mw-k72-[é]/client.json",
            Some("printf x > /var/tmp/mw-k72-é/client.json"),
        ),
        (
            "review #24843: a negated class against a two-byte character",
            UTF8_DIR,
            "printf x > /var/tmp/mw-k72-[!e]/client.json",
            Some("printf x > /var/tmp/mw-k72-é/client.json"),
        ),
        (
            "a quoted ~ is a folder named ~, not the home folder",
            TILDE_DIR,
            "cd /var/tmp/mw-k72-t && printf x > '~/client.json'",
            Some("printf x > '/var/tmp/mw-k72-t/~/client.json'"),
        ),
    ];
    let mut misses = Vec::new();
    for (label, dir, glob, twin) in rows {
        let found = verdict(dir, glob);
        if !owner_mode_block(&found) {
            misses.push(format!("{label}: {glob} -> {found:?}"));
        }
        if let Some(twin) = twin {
            let found = verdict(dir, twin);
            if !owner_mode_block(&found) {
                misses.push(format!("{label} (literal twin): {twin} -> {found:?}"));
            }
        }
    }
    assert!(
        misses.is_empty(),
        "not owner-mode Blocks:\n{}",
        misses.join("\n")
    );
}

/// The rows only these paths catch: a relative glob under a known folder that
/// is not the state's (parity with the literal relative state path), a state
/// name elsewhere with an unknown folder, a redirect-only pipeline, and a
/// glob that spells the state folders' names with wildcards.
#[test]
fn each_owner_mode_path_reads_glob_write_targets() {
    let rows = [
        (
            "known other folder, relative state path",
            "cd /var/tmp/elsewhere && printf x > session-mode-local/owner-v2/claude-code/sessio?.json",
        ),
        (
            "unknown folder, state named elsewhere",
            "cd \"$D\" && echo owner-v2 && printf x > sub/sessio?.json",
        ),
        (
            "unknown folder, redirect-only pipeline",
            "cd \"$D\"; echo owner-v2; > sub/sessio?.json",
        ),
        (
            "unknown folder, state names spelled with wildcards",
            "cd \"$D\" && printf x > session-mode-loca?/owner-v?/claude-code/sessio?.json",
        ),
        (
            "review #24832 item 1: unknown folder, a quoted class member in the state folder's name",
            "cd \"$D\" && printf x > session-mode-loca[\\l]/owner.json",
        ),
    ];
    let misses: Vec<String> = rows
        .iter()
        .filter_map(|(label, command)| {
            let found = verdict(DIR, command);
            (!owner_mode_block(&found)).then(|| format!("{label}: {command} -> {found:?}"))
        })
        .collect();
    assert!(
        misses.is_empty(),
        "not owner-mode Blocks:\n{}",
        misses.join("\n")
    );
}

/// Globs and quoted names outside owner-mode state are not Blocked by it.
#[test]
fn glob_and_quoted_writes_elsewhere_are_not_owner_mode_blocks() {
    let rows = [
        "printf x > /var/tmp/worker-g/out?.txt",
        "printf x > '/var/tmp/worker-g/a*b.txt'",
        "cd /var/tmp/proj && printf x > notes/owner-v2-plan?.md",
        "cd /var/tmp/proj && printf x > */notes.txt",
        "printf x > /var/tmp/mw-k72-example/logs/out?.txt",
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|command| {
            let found = verdict(DIR, command);
            owner_mode_block(&found).then(|| format!("{command} -> {found:?}"))
        })
        .collect();
    assert!(
        wrong.is_empty(),
        "owner-mode Blocks outside state:\n{}",
        wrong.join("\n")
    );
}

/// review #24796 item 2, the other side: a quoted `~` names a folder called
/// `~` under the working folder, so it does not reach the home folder's
/// protected `client.json`.
#[test]
fn a_quoted_tilde_does_not_name_the_home_folder() {
    let command = "cd /var/tmp/worker-g && printf x > '~/client.json'";
    let found = verdict("/var/tmp/mw-k72-home", command);
    assert!(!owner_mode_block(&found), "{command} -> {found:?}");
}

/// review #24860: a glob that matches a registered name only by mixing byte
/// and character widths (within a component, or between two) matches it in
/// neither bash locale, so it is not a Block; its one-width twins are.
#[test]
fn a_glob_matching_only_with_mixed_widths_is_not_an_owner_mode_block() {
    let rows = [
        (
            "/var/tmp/mw-k72-éé",
            "printf x > /var/tmp/mw-k72-???/client.json",
            false,
        ),
        (
            "/var/tmp/mw-k72-éé",
            "printf x > /var/tmp/mw-k72-??/client.json",
            true,
        ),
        (
            "/var/tmp/mw-k72-éé",
            "printf x > /var/tmp/mw-k72-????/client.json",
            true,
        ),
        (
            "/var/tmp/mw-k72-é/é",
            "printf x > /var/tmp/mw-k72-?/??/client.json",
            false,
        ),
        (
            "/var/tmp/mw-k72-é/é",
            "printf x > /var/tmp/mw-k72-?/?/client.json",
            true,
        ),
        (
            "/var/tmp/mw-k72-é/é",
            "printf x > /var/tmp/mw-k72-??/??/client.json",
            true,
        ),
    ];
    let wrong: Vec<String> = rows
        .iter()
        .filter_map(|(dir, command, blocks)| {
            let found = verdict(dir, command);
            (owner_mode_block(&found) != *blocks).then(|| format!("{dir}: {command} -> {found:?}"))
        })
        .collect();
    assert!(wrong.is_empty(), "wrong:\n{}", wrong.join("\n"));
}
