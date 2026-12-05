//! `modelwarden_protected_file`: a call that
//! writes, moves, deletes or re-permissions one of this install's own files
//! (the active config, its credentials store, the client discovery file, the
//! session-mode ledger, policy and key), or reads the session-mode signing
//! key. The proxy registers the exact paths at start
//! ([`crate::protected_files`]); without a registration nothing matches.
//!
//! Only exact paths count; reads of the other files (a backup copy *from*
//! the config, `jq . config.json`) stay clear. Interpreter source that opens
//! a file is left to the Python hazard rows and the judge, and a relative
//! path (after a `cd`) cannot be resolved here.

use crate::command_facts::{Dialect, FactsCache, heuristic_input};
use crate::file_effects::{FileEffect, file_effects, short_flag};
use crate::protected_files::ProtectedFiles;
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

/// Programs whose operands change a file's permissions, owner or attributes.
const PERMISSION_PROGRAMS: &[&str] = &["chmod", "chown", "chgrp", "chattr", "setfacl"];

/// Programs that use their operands' names, never their content.
pub(super) const NAME_ONLY_PROGRAMS: &[&str] = &[
    "ls", "stat", "du", "find", "test", "[", "echo", "printf", "basename", "dirname", "realpath",
    "readlink",
];

/// Programs that can delete, move, link, copy into or re-permission a whole
/// folder.
const FOLDER_CHANGING_PROGRAMS: &[&str] = &[
    "rm", "rmdir", "mv", "cp", "rsync", "install", "ln", "chmod", "chown", "chgrp", "chattr",
    "setfacl", "shred", "unlink",
];

/// Whether the call changes a protected file or reads a protected secret.
pub(super) fn modelwarden_protected_file(tc: &ToolCall, protected: &ProtectedFiles) -> bool {
    if protected.is_empty() {
        return false;
    }
    let input = heuristic_input(tc);
    // A model's prose names files without touching them.
    if matches!(input, Some((Dialect::Prose, _))) {
        return false;
    }
    let Some((Dialect::PosixShell, text)) = input else {
        // File tools: an editor's path names the file it writes; any tool's
        // path naming the signing key reads it.
        let name = wrapper_match_name(&tc.provider, &tc.name);
        let editor = super::transcript_write::EDITOR_TOOLS
            .iter()
            .any(|tool| name.eq_ignore_ascii_case(tool));
        return super::path_candidates_from_tool_call(tc)
            .iter()
            .any(|path| protected.is_secret(path) || editor && protected.is_protected(path));
    };
    // Parse only when the text names a protected file or its folder, or runs
    // a program that can delete, move, link or re-permission a folder above
    // one and names such a folder.
    let lower = text.to_ascii_lowercase();
    let names = protected
        .needles()
        .iter()
        .any(|needle| lower.contains(needle.as_str()));
    let folder_change = || {
        lower
            .split(|ch: char| !ch.is_ascii_alphanumeric())
            .any(|word| FOLDER_CHANGING_PROGRAMS.contains(&word))
            && protected
                .ancestor_needles()
                .iter()
                .any(|needle| lower.contains(needle.as_str()))
    };
    // A glob write can spell every name of the path with a wildcard, so the
    // name prefilter alone would miss it.
    let glob_write = || lower.contains('>') && lower.contains(['*', '?', '[']);
    if !names && !folder_change() && !glob_write() {
        return false;
    }
    let facts = FactsCache::new().get(Dialect::PosixShell, &text);
    let changes_protected = file_effects(&facts)
        .iter()
        .any(|target| match &target.effect {
            // Neither changes an existing file's content.
            FileEffect::MakeDirectory | FileEffect::Touch => false,
            // A copy *from* the key reads it; a copy from the config to a
            // backup changes nothing protected. A copy or move onto a folder
            // above protected files (`cp -r x/. ~/.config/modelwarden`)
            // replaces their content.
            FileEffect::CopiedFrom { source } => {
                protected.is_secret(source) || protected.is_protected_or_ancestor(&target.path)
            }
            FileEffect::MovedFrom { .. } => protected.is_protected_or_ancestor(&target.path),
            // Deleting or moving away a folder above protected files takes
            // them with it (`rm -rf ~/.config/modelwarden`, `rm ~/.config/modelwarden/*`).
            FileEffect::Delete | FileEffect::MovedAway => {
                protected.is_protected_or_ancestor(&target.path)
            }
            _ => protected.is_protected(&target.path),
        });
    if changes_protected {
        return true;
    }
    // Check write redirects that command facts keep apart: an unquoted glob
    // is checked as both its pattern and its literal text (in case the glob
    // matches nothing), and a quoted name is checked literally.
    if facts.derived.unlisted_write_targets.iter().any(|target| {
        target
            .pattern
            .as_deref()
            .is_some_and(|pattern| protected.is_protected_pattern(pattern))
            || protected.is_protected_literal(&target.value)
    }) {
        return true;
    }
    let operand = |word: &String| -> Vec<String> {
        // `--input=/path` and `if=/path` name the path after the `=`.
        let mut forms = vec![word.clone()];
        if let Some((_, value)) = word.split_once('=') {
            forms.push(value.to_string());
        }
        forms
    };
    for execution in facts.executions.iter().filter(|execution| execution.local) {
        // `argv` holds the operands only, not the program name.
        let words = || execution.argv.iter().flat_map(operand);
        let program = execution.program.normalized.as_str();
        if PERMISSION_PROGRAMS.contains(&program) {
            // A recursive change of a folder above protected files reaches
            // them; a plain one changes only that folder.
            let recursive = short_flag(&execution.argv, 'R')
                || execution.argv.iter().any(|word| word == "--recursive");
            if words().any(|word| {
                protected.is_protected(&word)
                    || recursive && protected.is_protected_or_ancestor(&word)
            }) {
                return true;
            }
        }
        // A link to (or over) a protected file or folder lets a later plain
        // write reach it.
        if program == "ln" && words().any(|word| protected.is_protected_or_ancestor(&word)) {
            return true;
        }
        // A word naming the key reads it. A glob that merely can match it
        // counts only for a program that opens its operands: `ls dir/*`
        // lists names, `cat dir/*` reads the key.
        let names_only = NAME_ONLY_PROGRAMS.contains(&program);
        if words().any(|word| {
            protected.is_secret(&word) && !(names_only && word.contains(['*', '?', '[']))
        }) {
            return true;
        }
    }
    // The facts keep only literal redirect targets, so a target written from
    // the home directory (`> ~/.config/…`) is read from the text here.
    let home_redirects = home_redirect_targets(&text);
    home_redirects.iter().any(|(output, target)| {
        if *output {
            protected.is_protected(target)
        } else {
            protected.is_secret(target)
        }
    }) || facts
        .derived
        .redirect_targets
        .iter()
        .any(|redirect| protected.is_secret(&redirect.target))
        || facts
            .derived
            .files_read
            .iter()
            .any(|file| protected.is_secret(file))
}

/// Redirect targets outside quotes that start at the home directory (`~/`,
/// `$HOME/`, `${HOME}/`), as `(is_output, word)`. Here-documents (`<<`) and
/// process substitutions (`<(`, `>(`) are skipped.
fn home_redirect_targets(text: &str) -> Vec<(bool, String)> {
    let bytes = text.as_bytes();
    let mut targets = Vec::new();
    let (mut single, mut double) = (false, false);
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        match byte {
            b'\\' if !single => index += 1,
            b'\'' if !double => single = !single,
            b'"' if !single => double = !double,
            b'>' | b'<' if !single && !double => {
                let mut output = byte == b'>';
                let mut cursor = index + 1;
                // `<<`, `<<-` and `<<<` take a delimiter or a string, not a
                // file; `<(` and `>(` are process substitutions.
                if byte == b'<' && bytes.get(cursor) == Some(&b'<') {
                    while bytes.get(cursor) == Some(&b'<') {
                        cursor += 1;
                    }
                    index = cursor;
                    continue;
                }
                if bytes.get(cursor) == Some(&b'(') {
                    index = cursor + 1;
                    continue;
                }
                while let Some(&next @ (b'>' | b'|' | b'&')) = bytes.get(cursor) {
                    // `<>` opens the file for writing too.
                    output |= next == b'>';
                    cursor += 1;
                }
                while matches!(bytes.get(cursor), Some(b' ' | b'\t')) {
                    cursor += 1;
                }
                let quote = match bytes.get(cursor) {
                    Some(&quote @ (b'"' | b'\'')) => {
                        cursor += 1;
                        Some(quote)
                    }
                    _ => None,
                };
                let start = cursor;
                while let Some(&next) = bytes.get(cursor) {
                    let ends = match quote {
                        Some(quote) => next == quote,
                        None => next.is_ascii_whitespace() || b";&|<>()`".contains(&next),
                    };
                    if ends {
                        break;
                    }
                    cursor += 1;
                }
                let word = &text[start..cursor];
                if ["~/", "$HOME/", "${HOME}/"]
                    .iter()
                    .any(|prefix| word.starts_with(prefix))
                {
                    targets.push((output, word.to_string()));
                }
                // Past a quoted target's closing quote, so it is not read as
                // an opening one.
                index = cursor + usize::from(quote.is_some());
                continue;
            }
            _ => {}
        }
        index += 1;
    }
    targets
}
