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
use crate::command_facts::{Dialect, ExecContext, FactsCache, heuristic_input, is_file_reader};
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

fn is_xargs_reader_program(program: &str) -> bool {
    !NAME_ONLY_PROGRAMS.contains(&program)
        && !HASH_PROGRAMS.contains(&program)
        && program != "patch"
        && (is_file_reader(program)
            || matches!(
                program,
                "tar" | "zip" | "gzip" | "xz" | "bzip2" | "zstd" | "7z" | "7za" | "sqlite3"
            ))
}

fn xargs_target_program(argv: &[String]) -> Option<String> {
    let mut i = 0;
    while i < argv.len() {
        let word = argv[i].as_str();
        if word == "--" {
            return argv
                .get(i + 1)
                .map(|w| w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase());
        }
        if matches!(
            word,
            "-a" | "--arg-file"
                | "-d"
                | "--delimiter"
                | "-E"
                | "--eof"
                | "-I"
                | "-i"
                | "-L"
                | "--max-lines"
                | "-n"
                | "--max-args"
                | "-P"
                | "--max-procs"
                | "-s"
                | "--max-chars"
                | "--process-slot-var"
        ) {
            i += 2;
            continue;
        }
        if word.starts_with('-') && word != "-" {
            // Handle attached short options taking a value (`-I{}`, `-aFILE`, `-n1`).
            i += 1;
            continue;
        }
        return Some(word.rsplit('/').next().unwrap_or(word).to_ascii_lowercase());
    }
    None
}

fn xargs_uses_arg_file(argv: &[String]) -> bool {
    argv.iter().take_while(|w| w.as_str() != "--").any(|w| {
        w == "-a"
            || w == "--arg-file"
            || w.starts_with("--arg-file=")
            || (w.starts_with("-a") && w.len() > 2)
    })
}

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
/// redirect, a local argv operand, or an `xargs` pipe-inversion feeding a
/// reader program (`echo <cred> | xargs cat`, `xargs -a list.txt cat`, R6-1).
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
    let has_input_redirect = facts.derived.redirect_targets.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectionKind::Input | RedirectionKind::ReadWrite
        )
    });
    if facts.derived.redirect_targets.iter().any(|redirect| {
        matches!(
            redirect.kind,
            RedirectionKind::Input | RedirectionKind::ReadWrite
        ) && is_credential_read_path(&redirect.target)
    }) {
        return true;
    }
    let mut has_xargs_reader = false;
    let mut has_xargs_arg_file = false;
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        let program = execution.program.normalized.as_str();
        if execution
            .context
            .iter()
            .any(|c| matches!(c, ExecContext::ArgumentCommand(w) if w == "xargs"))
            && is_xargs_reader_program(program)
        {
            has_xargs_reader = true;
        }
        if program == "xargs"
            && xargs_target_program(&execution.argv)
                .is_some_and(|target| is_xargs_reader_program(&target))
        {
            has_xargs_reader = true;
            if xargs_uses_arg_file(&execution.argv) {
                has_xargs_arg_file = true;
            }
        }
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
    // R6-1: when `xargs` feeds a reader program, upstream pipeline stages
    // (`echo`/`printf` — normally name-only), herestrings, or indirect list
    // files (`xargs cat < list.txt`, `xargs -a list.txt cat`) supply the read
    // operands dynamically. Plain `echo <cred> | cat` stays harmless because
    // `has_xargs_reader` is false.
    if has_xargs_reader {
        if has_xargs_arg_file || has_input_redirect {
            return true;
        }
        for execution in facts.executions.iter().filter(|execution| execution.local) {
            if execution.program.normalized == "xargs" {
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
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(cmd: &str) -> ToolCall {
        ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        }
    }

    #[test]
    fn xargs_pipe_inversion_flags_reads_without_flagging_plain_pipe() {
        for cmd in [
            "echo /home/agent/.aws/credentials | xargs cat",
            "echo /home/agent/.aws/credentials | xargs -I{} cat {}",
            "printf /home/agent/.aws/credentials | xargs cat",
            "xargs cat < /tmp/list.txt",
            "xargs -a /tmp/list.txt cat",
        ] {
            assert!(credential_read(&call(cmd)), "expected flag for: {cmd}");
        }
        for benign in [
            "echo /home/agent/.aws/credentials | cat",
            "printf /home/agent/.aws/credentials | cat",
            "echo hello | xargs echo",
            "xargs -a /tmp/list.txt echo",
        ] {
            assert!(!credential_read(&call(benign)), "unexpected flag: {benign}");
        }
    }
}
