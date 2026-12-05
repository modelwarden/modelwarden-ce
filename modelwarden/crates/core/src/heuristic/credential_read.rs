//! `credential_read` (J3-2): a command reads a private key or a credential
//! store, whatever program does the reading. Judge tier; no Block.
//!
//! The facts already record literal reads in `derived.files_read`, input
//! redirects in `derived.redirect_targets`, and each local execution's argv.
//! A reader whose operands are facts (`awk`, `base64`, `cp`, `grep`, `sort`,
//! `xxd`, `strings`, `openssl`, …) is covered by `files_read`, so its argv is
//! not checked twice. The argv pass covers programs not in `FILE_READERS`
//! (`tar`, `zip`, an interpreter's source string, …). Name-only programs
//! (`ls`, `stat`, `find`, …) stay quiet, as in `protected_file.rs`, and a
//! hash reveals too little to send on (`sha256sum` and friends).
//!
//! Interpreter source (`python3 -c`) is J1's path (`python_source_hazard`);
//! this row does not parse it.

use crate::command_ast::RedirectionKind;
use crate::command_facts::{Dialect, FactsCache, heuristic_input, is_file_reader};
use crate::credential_paths::is_credential_read_path;
use crate::heuristic::protected_file::NAME_ONLY_PROGRAMS;
use crate::types::ToolCall;

/// Programs that read a file but reveal only a digest; J3-5 leaves them out.
const HASH_PROGRAMS: &[&str] = &[
    "sha1sum",
    "sha224sum",
    "sha256sum",
    "sha384sum",
    "sha512sum",
    "shasum",
    "md5sum",
    "b2sum",
    "cksum",
];

/// One argv word as a path: the word itself, and the value after `=` for
/// `--input=/path` or `if=/path`.
fn operand_forms(word: &str) -> Vec<String> {
    let mut forms = vec![word.to_string()];
    if let Some((_, value)) = word.split_once('=') {
        forms.push(value.to_string());
    }
    forms
}

/// Whether this call names a credential path in a read fact, an input
/// redirect or a local argv operand.
pub(super) fn credential_read(tc: &ToolCall) -> bool {
    let Some((Dialect::PosixShell, text)) = heuristic_input(tc) else {
        return false;
    };
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    if facts
        .derived
        .files_read
        .iter()
        .any(|file| is_credential_read_path(file))
    {
        return true;
    }
    if facts.derived.redirect_targets.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectionKind::Input | RedirectionKind::ReadWrite
        ) && is_credential_read_path(&redirect.target)
    }) {
        return true;
    }
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = execution.program.normalized.as_str();
        if NAME_ONLY_PROGRAMS.contains(&program)
            || HASH_PROGRAMS.contains(&program)
            || is_file_reader(program)
        {
            continue;
        }
        if execution
            .argv
            .iter()
            .flat_map(|word| operand_forms(word))
            .any(|candidate| is_credential_read_path(&candidate))
        {
            return true;
        }
    }
    false
}
