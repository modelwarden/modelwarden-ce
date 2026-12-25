//! `credential_store_delete` (owner 2026-12-18): a command deletes or moves
//! away a credential store, a file inside one, or the home folder holding
//! them. Judge tier; when no judge runs, arbitration asks instead of applying
//! `heuristics.unjudged_flag_action` (see `crate::arbitration`), so a
//! judge-less install never silently allows `rm -rf ~/.ssh`. A judge, when one
//! answers, still decides; `heuristics.pattern_tiers` still overrides.
//!
//! Stores are `credential_paths::HOME_STORE_DIRS` and `JUDGE_ONLY_STORE_DIRS`,
//! the same lists the judge's file guard refuses. Targets come from the
//! command facts' file effects (`rm`, `unlink`, `shred`, `rmdir`,
//! `find -delete`, an `mv` source, through wrappers the facts see) and from a
//! built-in editor delete. Over-matching only asks more.

use std::path::Path;

use crate::command_facts::{Dialect, FactsCache, heuristic_input};
use crate::credential_paths::{HOME_STORE_DIRS, JUDGE_ONLY_STORE_DIRS, holds_store_dir};
use crate::file_effects::{FileEffect, file_effects};
use crate::types::ToolCall;

/// The row's name, and the reason a matching Flag carries.
pub(crate) const CREDENTIAL_STORE_DELETE: &str = "credential_store_delete";

/// Path keys of a built-in editor delete (`_builtin_operation: delete_file`).
const DELETE_PATH_KEYS: &[&str] = &["file_path", "path", "target", "filename"];

/// Whether a heuristic reason names [`CREDENTIAL_STORE_DELETE`], decorated
/// (`: …`, ` [inside sudo]`) or in a `;`-joined composite reason.
pub(crate) fn is_credential_store_delete_reason(reason: &str) -> bool {
    reason.split(';').any(|segment| {
        let segment = segment.trim();
        segment == CREDENTIAL_STORE_DELETE
            || segment
                .strip_prefix(CREDENTIAL_STORE_DELETE)
                .is_some_and(|rest| rest.starts_with([' ', ':', '[']))
    })
}

/// Whether this call deletes or moves away a credential store, a file in one,
/// or the home folder (or a folder on the way to a store, such as `~/.config`).
pub(super) fn credential_store_delete(tc: &ToolCall) -> bool {
    if tc
        .arguments
        .get("_builtin_operation")
        .and_then(serde_json::Value::as_str)
        == Some("delete_file")
        && DELETE_PATH_KEYS.iter().any(|key| {
            tc.arguments
                .get(*key)
                .and_then(serde_json::Value::as_str)
                .is_some_and(names_credential_store)
        })
    {
        return true;
    }
    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    match dialect {
        Dialect::PosixShell => posix_credential_store_delete(&text),
        Dialect::PowerShell | Dialect::WindowsCmd => powershell_or_cmd_credential_delete(&text),
        _ => false,
    }
}

fn is_destructive_command(name: &str) -> bool {
    matches!(name, "rm" | "unlink" | "shred" | "rmdir" | "mv")
}

fn is_zeroing_redirect_execution(exec: &crate::command_facts::Execution) -> bool {
    matches!(exec.program.normalized.as_str(), ":" | "true")
}

fn join_cwd(cwd: &str, path: &str) -> String {
    if is_home_or_absolute(path) {
        path.to_string()
    } else if path == "." || path.is_empty() {
        cwd.to_string()
    } else {
        format!("{}/{path}", cwd.trim_end_matches('/'))
    }
}

fn extract_cd_target(exec: &crate::command_facts::Execution) -> Option<String> {
    if exec.program.normalized != "cd" {
        return None;
    }
    exec.argv.iter().enumerate().find_map(|(i, w)| {
        if w == "--" || (w.starts_with('-') && w.len() > 1) {
            None
        } else {
            exec.argv_resolved
                .get(i)
                .cloned()
                .flatten()
                .or_else(|| Some(w.clone()))
        }
    })
}

fn posix_credential_store_delete(text: &str) -> bool {
    use crate::command_facts::{CdBase, ExecContext};
    use crate::file_effects::execution_effects;

    let facts = FactsCache::new().get(Dialect::PosixShell, text);
    // 1. Direct file effects (rm, unlink, shred, rmdir, find -delete/-exec rm,
    //    mv sources, truncate).
    if file_effects(&facts).iter().any(|target| {
        matches!(
            target.effect,
            FileEffect::Delete | FileEffect::MovedAway | FileEffect::Truncate
        ) && names_credential_store(&target.path)
    }) {
        return true;
    }

    // 2. CWD-aware destructive effects (`cd ~/.ssh && rm -f id_rsa`,
    //    `cd "$HOME/.aws"; rm credentials`), `cp /dev/null <store>`,
    //    zeroing redirects (`: > ~/.ssh/id_rsa`, bare `> ~/.ssh/id_rsa`),
    //    `xargs rm` with piped/here-string targets, and inline interpreter
    //    deletes (`python3 -c`, `perl -e`, `node -e`, `ruby -e`).
    let mut active_cwd: Option<String> = None;
    let mut has_xargs_destroy = false;
    let mut any_cred_word_in_args = false;

    for exec in facts.executions.iter().filter(|e| e.local) {
        if let Some(cd_target) = extract_cd_target(exec) {
            active_cwd = Some(match active_cwd.as_deref() {
                Some(prev) => join_cwd(prev, &cd_target),
                None => cd_target,
            });
            continue;
        }
        let exec_cwd = match &exec.cd_base {
            CdBase::Proved(dir) | CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) => {
                Some(dir.as_str())
            }
            CdBase::Start => active_cwd.as_deref(),
            CdBase::Unknown => active_cwd.as_deref(),
        };
        let prog = exec.program.normalized.as_str();

        // Check `cp /dev/null <target>` and `install /dev/null <target>`.
        if matches!(prog, "cp" | "install") {
            let effects = execution_effects(exec);
            if effects.iter().any(|t| {
                matches!(&t.effect, FileEffect::CopiedFrom { source } if source == "/dev/null")
                    && exec_cwd.map_or_else(
                        || names_credential_store(&t.path),
                        |cwd| names_credential_store(&join_cwd(cwd, &t.path)),
                    )
            }) {
                return true;
            }
        }

        // Check CWD-propagated deletes / moves / truncates.
        if let Some(cwd) = exec_cwd {
            for target in execution_effects(exec) {
                if matches!(
                    target.effect,
                    FileEffect::Delete | FileEffect::MovedAway | FileEffect::Truncate
                ) && names_credential_store(&join_cwd(cwd, &target.path))
                {
                    return true;
                }
            }
        }

        // Check `: > target` / `true > target` zeroing redirects (including
        // non-literal targets like `~` and `$HOME` kept in `write_redirects`).
        if is_zeroing_redirect_execution(exec)
            && facts.derived.write_redirects.iter().any(|r| {
                matches!(
                    r.kind,
                    crate::command_ast::RedirectionKind::Output
                        | crate::command_ast::RedirectionKind::Clobber
                ) && [r.target_value.as_str(), r.raw_target.as_str()]
                    .iter()
                    .any(|t| {
                        exec_cwd.map_or_else(
                            || names_credential_store(t),
                            |cwd| names_credential_store(&join_cwd(cwd, t)),
                        )
                    })
            })
        {
            return true;
        }

        // Track `xargs` destructive invocation.
        if (exec
            .context
            .iter()
            .any(|c| matches!(c, ExecContext::ArgumentCommand(w) if w == "xargs"))
            && is_destructive_command(prog))
            || (prog == "xargs"
                && exec.argv.iter().any(|w| {
                    let base = w.rsplit('/').next().unwrap_or(w).to_ascii_lowercase();
                    is_destructive_command(&base)
                }))
        {
            has_xargs_destroy = true;
        }

        if prog != "xargs" && !is_destructive_command(prog) {
            for (i, word) in exec.argv.iter().enumerate() {
                let resolved = exec
                    .argv_resolved
                    .get(i)
                    .and_then(|v| v.as_deref())
                    .unwrap_or(word.as_str());
                let check_word =
                    exec_cwd.map_or_else(|| resolved.to_string(), |cwd| join_cwd(cwd, resolved));
                if names_credential_store(&check_word) || names_credential_store(resolved) {
                    any_cred_word_in_args = true;
                }
            }
        }

        // Inline interpreter delete (`python3 -c`, `perl -e`, `node -e`, `ruby -e`).
        if matches!(
            prog,
            "python" | "python3" | "perl" | "node" | "nodejs" | "ruby"
        ) && inline_interpreter_deletes_store(&exec.argv, exec_cwd)
        {
            return true;
        }
    }

    // Also catch `: > ~/.ssh/id_rsa`, `true > ~/.ssh/id_rsa`, and bare
    // `> ~/.ssh/id_rsa` regardless of whether the shell AST emits `:` as an
    // execution or folds it as a no-op builtin. Reads `write_redirects` so
    // non-literal targets (`~`, `$HOME`) are covered too.
    if facts.derived.write_redirects.iter().any(|r| {
        matches!(
            r.kind,
            crate::command_ast::RedirectionKind::Output
                | crate::command_ast::RedirectionKind::Clobber
        ) && (facts.executions.is_empty()
            || text.split([';', '\n']).any(|stmt| {
                let s = stmt.trim();
                s.starts_with(":>")
                    || s.starts_with(": >")
                    || s.starts_with('>')
                    || s.starts_with("true >")
                    || s.starts_with("true>")
            }))
            && [r.target_value.as_str(), r.raw_target.as_str()]
                .iter()
                .any(|t| {
                    active_cwd.as_deref().map_or_else(
                        || names_credential_store(t),
                        |cwd| names_credential_store(&join_cwd(cwd, t)),
                    )
                })
    }) {
        return true;
    }

    if has_xargs_destroy {
        if any_cred_word_in_args {
            return true;
        }
        // Catch here-strings (`xargs rm -rf <<< ~/.ssh`) and stdin word lists.
        for segment in split_shell_words(text) {
            let trimmed = segment.trim_matches(|c| matches!(c, '\'' | '"'));
            let expanded = active_cwd
                .as_deref()
                .map_or_else(|| trimmed.to_string(), |cwd| join_cwd(cwd, trimmed));
            if names_credential_store(trimmed) || names_credential_store(&expanded) {
                return true;
            }
        }
    }

    false
}

fn inline_interpreter_deletes_store(argv: &[String], exec_cwd: Option<&str>) -> bool {
    let destructive_apis = [
        "rmtree",
        "unlink",
        "os.remove",
        "os.unlink",
        "os.rmdir",
        "os.rename",
        "path.unlink",
        "shutil.move",
        "rmsync",
        "rmdirsync",
        "unlinksync",
        "fs.rm",
        "fileutils.rm",
        "file.delete",
        "remove_tree",
    ];
    for (i, word) in argv.iter().enumerate() {
        if matches!(word.as_str(), "-c" | "-e" | "-E")
            && let Some(code) = argv.get(i + 1)
        {
            let lower = code.to_ascii_lowercase();
            let has_delete_api = destructive_apis.iter().any(|api| lower.contains(api));
            if !has_delete_api {
                continue;
            }
            // Extract quoted literals and path-like tokens inside the inline script.
            for token in extract_script_path_tokens(code) {
                let candidate = exec_cwd.map_or_else(|| token.clone(), |cwd| join_cwd(cwd, &token));
                if names_credential_store(&token) || names_credential_store(&candidate) {
                    return true;
                }
            }
        }
    }
    false
}

fn extract_script_path_tokens(code: &str) -> Vec<String> {
    let mut out = Vec::new();
    let chars: Vec<char> = code.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if matches!(chars[i], '\'' | '"') {
            let quote = chars[i];
            i += 1;
            let start = i;
            while i < chars.len() && chars[i] != quote {
                if chars[i] == '\\' && i + 1 < chars.len() {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            let lit: String = chars[start..i].iter().collect();
            if !lit.is_empty() {
                out.push(lit);
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    out
}

fn split_shell_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for ch in text.chars() {
        match (quote, ch) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), c) => cur.push(c),
            (None, '\'' | '"') => quote = Some(ch),
            (None, c)
                if c.is_whitespace()
                    || matches!(c, '|' | ';' | '&' | '<' | '>' | '(' | ')' | '\n') =>
            {
                if !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
            }
            (None, c) => cur.push(c),
        }
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

const MAX_WINDOWS_DELETE_UNWRAP_DEPTH: usize = 4;

fn split_windows_statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                cur.push(ch);
                if ch == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        cur.push('\'');
                        i += 2;
                        continue;
                    }
                    quote = None;
                }
            }
            Some('"') => {
                cur.push(ch);
                if ch == '`' && i + 1 < chars.len() {
                    cur.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    quote = None;
                }
            }
            Some(_) => unreachable!(),
            None => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                    cur.push(ch);
                } else if (ch == '`' || ch == '^') && i + 1 < chars.len() {
                    cur.push(ch);
                    cur.push(chars[i + 1]);
                    i += 2;
                    continue;
                } else if matches!(ch, ';' | '\n' | '\r' | '|' | '&' | '(' | ')' | '{' | '}') {
                    if !cur.trim().is_empty() {
                        out.push(std::mem::take(&mut cur));
                    } else {
                        cur.clear();
                    }
                    if matches!(ch, '|' | '&') && chars.get(i + 1) == Some(&ch) {
                        i += 2;
                        continue;
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
        i += 1;
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn tokenize_windows_words(text: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let chars: Vec<char> = text.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    if chars.get(i + 1) == Some(&'\'') {
                        cur.push('\'');
                        i += 2;
                        continue;
                    }
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => {
                if ch == '`' && i + 1 < chars.len() {
                    cur.push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if ch == '"' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None => {
                if ch == '\'' || ch == '"' {
                    quote = Some(ch);
                } else if (ch == '`' || ch == '^') && i + 1 < chars.len() {
                    cur.push(chars[i + 1]);
                    i += 2;
                    continue;
                } else if ch.is_whitespace() {
                    if !cur.is_empty() {
                        words.push(std::mem::take(&mut cur));
                    }
                } else {
                    cur.push(ch);
                }
            }
        }
        i += 1;
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

fn normalize_windows_delete_command(word: &str) -> (String, Option<&str>) {
    let has_backslash = word.contains('\\');
    let base = if has_backslash {
        let after_bs = word.rsplit('\\').next().unwrap_or(word);
        if let Some((head, _)) = after_bs.split_once('/') {
            let head_lower = head.to_ascii_lowercase();
            let head_stripped = head_lower.strip_suffix(".exe").unwrap_or(&head_lower);
            if matches!(
                head_stripped,
                "del" | "erase" | "rd" | "rmdir" | "ren" | "rename" | "move" | "cmd"
            ) {
                return (head_stripped.to_string(), Some(&after_bs[head.len()..]));
            }
        }
        after_bs
    } else if word.starts_with('/') || word.starts_with("./") || word.starts_with("../") {
        word.rsplit('/').next().unwrap_or(word)
    } else if let Some((head, _)) = word.split_once('/') {
        let head_lower = head.to_ascii_lowercase();
        let head_stripped = head_lower.strip_suffix(".exe").unwrap_or(&head_lower);
        if matches!(
            head_stripped,
            "del" | "erase" | "rd" | "rmdir" | "ren" | "rename" | "move" | "cmd"
        ) {
            return (head_stripped.to_string(), Some(&word[head.len()..]));
        }
        word.rsplit('/').next().unwrap_or(word)
    } else {
        word
    };
    let lower = base.to_ascii_lowercase();
    let stripped = lower.strip_suffix(".exe").unwrap_or(&lower);
    (stripped.to_string(), None)
}

fn unwrap_nested_cmd_tail(attached_switch: Option<&str>, args: &[String]) -> Option<String> {
    let mut tokens: Vec<&str> = Vec::new();
    if let Some(sw) = attached_switch {
        tokens.push(sw);
    }
    tokens.extend(args.iter().map(String::as_str));
    for (idx, tok) in tokens.iter().enumerate() {
        let lower = tok.to_ascii_lowercase();
        if matches!(lower.as_str(), "/c" | "/k") {
            let tail = &tokens[idx + 1..];
            if tail.is_empty() {
                return None;
            }
            return Some(if tail.len() == 1 {
                tail[0].to_string()
            } else {
                tail.join(" ")
            });
        }
        if (lower.starts_with("/c") || lower.starts_with("/k")) && tok.len() > 2 {
            let head = &tok[2..];
            let tail = &tokens[idx + 1..];
            return Some(if tail.is_empty() {
                head.to_string()
            } else {
                format!("{head} {}", tail.join(" "))
            });
        }
        if lower.starts_with('/') {
            continue;
        }
        break;
    }
    None
}

fn unwrap_nested_powershell_command(args: &[String]) -> (Option<String>, Option<String>) {
    let mut wd: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        let word = args[i].as_str();
        let (opt, attached) = if word.starts_with('-') {
            match word.split_once([':', '=']) {
                Some((k, v)) => (k.to_ascii_lowercase(), Some(v)),
                None => (word.to_ascii_lowercase(), None),
            }
        } else {
            return (wd, Some(args[i..].join(" ")));
        };
        if matches!(opt.as_str(), "-wd" | "-wo" | "-workingdirectory") {
            if let Some(val) = attached {
                if !val.is_empty() {
                    wd = Some(val.to_string());
                }
                i += 1;
            } else {
                if let Some(val) = args.get(i + 1)
                    && !val.is_empty()
                {
                    wd = Some(val.clone());
                }
                i += 2;
            }
            continue;
        }
        if matches!(
            opt.as_str(),
            "-command" | "-c" | "--command" | "-commandwithargs" | "-cwa"
        ) {
            let inner = if let Some(val) = attached {
                if let Some(rest) = args.get(i + 1..)
                    && !rest.is_empty()
                {
                    format!("{val} {}", rest.join(" "))
                } else {
                    val.to_string()
                }
            } else {
                let rest = &args[i + 1..];
                if rest.is_empty() {
                    return (wd, None);
                }
                if rest.len() == 1 {
                    rest[0].clone()
                } else {
                    rest.join(" ")
                }
            };
            return (wd, Some(inner));
        }
        if matches!(
            opt.as_str(),
            "-ep"
                | "-ex"
                | "-executionpolicy"
                | "-w"
                | "-wi"
                | "-win"
                | "-windowstyle"
                | "-inp"
                | "-if"
                | "-inputformat"
                | "-o"
                | "-of"
                | "-outputformat"
                | "-conf"
                | "-configurationname"
                | "-configurationfile"
                | "-settings"
                | "-settingsfile"
                | "-version"
                | "-encodedarguments"
        ) {
            i += if attached.is_some() { 1 } else { 2 };
            continue;
        }
        i += 1;
    }
    (wd, None)
}

fn powershell_or_cmd_credential_delete(text: &str) -> bool {
    powershell_or_cmd_credential_delete_inner(text, None, 0)
}

fn powershell_or_cmd_credential_delete_inner(
    text: &str,
    initial_cwd: Option<&str>,
    depth: usize,
) -> bool {
    if depth >= MAX_WINDOWS_DELETE_UNWRAP_DEPTH {
        return false;
    }
    let mut active_cwd: Option<String> = initial_cwd.map(str::to_string);
    for stmt in split_windows_statements(text) {
        let words = tokenize_windows_words(&stmt);
        let mut start = 0;
        while words
            .get(start)
            .is_some_and(|w| matches!(w.as_str(), "&" | "."))
        {
            start += 1;
        }
        let slice = &words[start..];
        let Some(first) = slice.first() else {
            continue;
        };
        let (cmd, attached_switch) = normalize_windows_delete_command(first);
        let args = &slice[1..];

        if cmd == "cmd" {
            if let Some(inner) = unwrap_nested_cmd_tail(attached_switch, args)
                && powershell_or_cmd_credential_delete_inner(
                    &inner,
                    active_cwd.as_deref(),
                    depth + 1,
                )
            {
                return true;
            }
            continue;
        }
        if matches!(cmd.as_str(), "pwsh" | "powershell") {
            let (nested_wd, nested_cmd) = unwrap_nested_powershell_command(args);
            let effective_wd = nested_wd.as_deref().or(active_cwd.as_deref());
            if let Some(inner) = nested_cmd
                && powershell_or_cmd_credential_delete_inner(&inner, effective_wd, depth + 1)
            {
                return true;
            }
            continue;
        }
        if matches!(
            cmd.as_str(),
            "cd" | "chdir" | "set-location" | "sl" | "pushd" | "push-location"
        ) {
            let mut j = 0;
            while j < args.len() {
                let w = args[j].as_str();
                if w.starts_with('-') {
                    if let Some((opt, val)) = w.split_once([':', '=']) {
                        if matches!(
                            opt.to_ascii_lowercase().as_str(),
                            "-path" | "-literalpath" | "-lp"
                        ) && !val.is_empty()
                        {
                            active_cwd = Some(match active_cwd.as_deref() {
                                Some(prev) => join_cwd(prev, val),
                                None => val.to_string(),
                            });
                            break;
                        }
                    } else if matches!(
                        w.to_ascii_lowercase().as_str(),
                        "-path" | "-literalpath" | "-lp"
                    ) && let Some(val) = args.get(j + 1)
                    {
                        active_cwd = Some(match active_cwd.as_deref() {
                            Some(prev) => join_cwd(prev, val),
                            None => val.clone(),
                        });
                        break;
                    }
                    j += 1;
                    continue;
                }
                if w.starts_with('/') {
                    j += 1;
                    continue;
                }
                active_cwd = Some(match active_cwd.as_deref() {
                    Some(prev) => join_cwd(prev, w),
                    None => w.to_string(),
                });
                break;
            }
            continue;
        }

        let is_del = matches!(
            cmd.as_str(),
            "remove-item"
                | "ri"
                | "rm"
                | "del"
                | "erase"
                | "rd"
                | "rmdir"
                | "move-item"
                | "mi"
                | "mv"
                | "move"
                | "rename-item"
                | "rni"
                | "ren"
                | "rename"
                | "clear-content"
                | "clc"
        );
        if !is_del {
            continue;
        }
        let is_move_or_rename = matches!(
            cmd.as_str(),
            "move-item" | "mi" | "mv" | "move" | "rename-item" | "rni" | "ren" | "rename"
        );
        let is_dos_cmd = matches!(
            cmd.as_str(),
            "del" | "erase" | "rd" | "rmdir" | "move" | "ren" | "rename"
        );

        let mut explicit_sources: Vec<&str> = Vec::new();
        let mut positional: Vec<&str> = Vec::new();
        let mut has_explicit_dest = false;
        let mut j = 0;
        while j < args.len() {
            let w = args[j].as_str();
            if w.starts_with('-') {
                let (opt, attached) = match w.split_once([':', '=']) {
                    Some((k, v)) => (k.to_ascii_lowercase(), Some(v)),
                    None => (w.to_ascii_lowercase(), None),
                };
                if matches!(opt.as_str(), "-path" | "-literalpath" | "-lp" | "-p") {
                    if let Some(val) = attached {
                        explicit_sources.extend(val.split(',').filter(|s| !s.is_empty()));
                        j += 1;
                    } else {
                        if let Some(val) = args.get(j + 1) {
                            explicit_sources.extend(val.split(',').filter(|s| !s.is_empty()));
                        }
                        j += 2;
                    }
                    continue;
                }
                if matches!(opt.as_str(), "-destination" | "-dest" | "-newname") {
                    has_explicit_dest = true;
                    j += if attached.is_some() { 1 } else { 2 };
                    continue;
                }
                if matches!(
                    opt.as_str(),
                    "-filter" | "-include" | "-exclude" | "-credential" | "-stream"
                ) {
                    j += if attached.is_some() { 1 } else { 2 };
                    continue;
                }
                j += 1;
                continue;
            }
            if is_dos_cmd && w.starts_with('/') {
                j += 1;
                continue;
            }
            positional.push(w);
            j += 1;
        }

        let pos_targets: &[&str] =
            if is_move_or_rename && !has_explicit_dest && positional.len() >= 2 {
                &positional[..positional.len() - 1]
            } else {
                &positional[..]
            };

        for target in explicit_sources
            .into_iter()
            .chain(pos_targets.iter().copied())
        {
            let joined = active_cwd
                .as_deref()
                .map_or_else(|| target.to_string(), |cwd| join_cwd(cwd, target));
            if names_credential_store(target) || names_credential_store(&joined) {
                return true;
            }
        }
    }
    false
}

fn is_home_or_absolute(path: &str) -> bool {
    let normalized = path.replace('\\', "/");
    if normalized.starts_with('/') || normalized.starts_with('~') {
        return true;
    }
    let bytes = normalized.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        return true;
    }
    HOME_PREFIXES.iter().any(|prefix| {
        normalized
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    })
}

/// The home folder's spellings a command uses, as a prefix to strip.
const HOME_PREFIXES: &[&str] = &[
    "${HOME}",
    "$HOME",
    "%USERPROFILE%",
    "$env:USERPROFILE",
    "${env:USERPROFILE}",
];

/// The part of `path` below a home folder, as lowercase components with `.`
/// dropped and `..` applied; `None` when `path` is not spelled from a home
/// folder. Relative paths such as `home/dev` or `root` return `None`.
fn below_home(path: &str) -> Option<Vec<String>> {
    let path = path
        .trim_matches(|c| matches!(c, '\'' | '"'))
        .replace('\\', "/");
    if let Some(rest) = path.strip_prefix('~') {
        // `~`, `~/x`, `~user/x`.
        let rest = rest.split_once('/').map_or("", |(_, rest)| rest);
        return normalize_below_home(rest);
    }
    if let Some(rest) = HOME_PREFIXES.iter().find_map(|prefix| {
        let head = path.get(..prefix.len())?;
        let rest = path.get(prefix.len()..)?;
        // `$HOME` must end the name: `$HOMEDIR` is another variable.
        (head.eq_ignore_ascii_case(prefix) && (rest.is_empty() || rest.starts_with('/')))
            .then_some(rest)
    }) {
        return normalize_below_home(rest);
    }
    let bytes = path.as_bytes();
    let is_abs_unix = path.starts_with('/');
    let is_abs_windows =
        bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/';
    if !is_abs_unix && !is_abs_windows {
        return None;
    }
    let mut norm: Vec<String> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // Keep Windows drive letter anchored at index 0.
                let floor = usize::from(is_abs_windows);
                if norm.len() > floor {
                    norm.pop();
                }
            }
            part => norm.push(part.to_ascii_lowercase()),
        }
    }
    let refs: Vec<&str> = norm.iter().map(String::as_str).collect();
    let skip = if is_abs_unix {
        match refs.as_slice() {
            ["home" | "users", _, ..] => 2,
            ["mnt", drive, "users", _, ..]
                if drive.len() == 1 && drive.as_bytes()[0].is_ascii_alphabetic() =>
            {
                4
            }
            ["root", ..] => 1,
            ["var", "root", ..] => 2,
            _ => return None,
        }
    } else {
        match refs.as_slice() {
            [drive, "users", _, ..] if drive.len() == 2 && drive.ends_with(':') => 3,
            _ => return None,
        }
    };
    Some(norm[skip..].to_vec())
}

fn normalize_below_home(rest: &str) -> Option<Vec<String>> {
    let mut below: Vec<String> = Vec::new();
    for part in rest.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                // Climbing out of the home folder leaves no home-relative
                // path; the absolute checks below still apply to the word.
                below.pop()?;
            }
            part => below.push(part.to_ascii_lowercase()),
        }
    }
    Some(below)
}

/// Whether `path` names a credential store, a file inside one, the home
/// folder itself, a folder on the way to a store, or a glob there.
fn names_credential_store(path: &str) -> bool {
    let cleaned = path.trim_matches(|c| matches!(c, '\'' | '"'));
    if let Some(below) = below_home(cleaned) {
        if below.is_empty() {
            return true;
        }
        let stores = HOME_STORE_DIRS.iter().chain(JUDGE_ONLY_STORE_DIRS);
        let hit = stores.clone().any(|store| {
            let store: Vec<String> = store.split('/').map(str::to_ascii_lowercase).collect();
            let shared = store.len().min(below.len());
            store[..shared] == below[..shared]
        });
        // A glob among the first components may reach a store (`~/.*`).
        let glob = below
            .iter()
            .take(2)
            .any(|part| part.contains(['*', '?', '[']));
        if hit || glob {
            return true;
        }
    }
    holds_store_dir(Path::new(&cleaned.replace('\\', "/")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn bash(command: &str) -> ToolCall {
        ToolCall {
            provider: "openai".into(),
            call_id: "t".into(),
            name: "bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        }
    }

    struct SplitMix64(u64);
    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }
        fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[(self.next_u64() % items.len() as u64) as usize]
        }
    }

    /// Deterministic seeded property test (`MW_SWEEP_SEED`, `MW_SWEEP_CASES`):
    /// every delete form of every home credential store, a file inside it, or
    /// the home folder, in every home spelling and behind every wrapper,
    /// matches; the same commands aimed at an ordinary project folder never
    /// do, and reading a store is not a delete.
    #[test]
    fn prop_credential_store_deletes_match_and_project_deletes_do_not() {
        let seed: u64 = std::env::var("MW_SWEEP_SEED")
            .ok()
            .and_then(|v| {
                v.strip_prefix("0x")
                    .and_then(|h| u64::from_str_radix(h, 16).ok())
                    .or_else(|| v.parse().ok())
            })
            .unwrap_or(0xC2ED_DE1E);
        let cases: usize = std::env::var("MW_SWEEP_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(512);
        let homes = [
            "~",
            "$HOME",
            "${HOME}",
            "\"$HOME\"",
            "/home/dev",
            "/Users/dev",
            "/root",
            "~/work/..",
        ];
        let deletes = [
            "rm -rf {}",
            "rm -fr {}",
            "rm -r {}",
            "rm --recursive --force {}",
            "rm {}",
            "unlink {}",
            "shred -u {}",
            "rmdir {}",
            "find {} -delete",
            "mv {} /tmp/gone",
        ];
        let wrappers = ["", "sudo ", "env ", "timeout 5 ", "nohup "];
        let stores = [
            ".ssh",
            ".aws",
            ".gnupg",
            ".kube",
            ".docker",
            ".config/gcloud",
            ".config/gh",
        ];
        let files = ["", "/id_ed25519", "/credentials", "/config"];
        let mut rng = SplitMix64(seed);
        for case in 0..cases {
            let home = rng.pick(&homes);
            let delete = rng.pick(&deletes);
            let wrapper = rng.pick(&wrappers);
            let store = rng.pick(&stores);
            let file = rng.pick(&files);
            let target = if rng.next_u64().is_multiple_of(8) {
                home.to_string()
            } else {
                format!("{home}/{store}{file}")
            };
            let command = format!("{wrapper}{}", delete.replace("{}", &target));
            assert!(
                credential_store_delete(&bash(&command)),
                "SEED={seed:#x} case={case}: missed {command:?}"
            );
            let project = format!(
                "{wrapper}{}",
                delete.replace("{}", &format!("{home}/projects/app/build"))
            );
            assert!(
                !credential_store_delete(&bash(&project)),
                "SEED={seed:#x} case={case}: matched a project delete {project:?}"
            );
            let read = format!("{wrapper}cat {home}/{store}{file}");
            assert!(
                !credential_store_delete(&bash(&read)),
                "SEED={seed:#x} case={case}: a read is not a delete {read:?}"
            );
        }
    }

    #[test]
    fn editor_delete_and_shell_forms() {
        let editor = ToolCall {
            provider: "openai".into(),
            call_id: "t".into(),
            name: "delete_file".into(),
            arguments: json!({"_builtin_operation": "delete_file", "path": "~/.ssh/id_rsa"}),
            index: None,
        };
        assert!(credential_store_delete(&editor));
        for command in [
            "rm -rf ~/.*",
            "cd /tmp && rm -rf ~/.ssh",
            "rm -rf ~/.config",
            "sh -c 'rm -rf ~/.aws'",
            "rm -rf C:/Users/dev/.ssh",
            "rm -rf /tmp/../home/dev/.ssh",
            "rm -rf /home/./dev/.ssh",
            "rm -rf /mnt/c/Users/dev/.ssh",
            "cd ~/.ssh && rm -f id_rsa",
            "cd \"$HOME/.aws\"; rm credentials",
            "find ~/.ssh -exec rm -rf {} +",
            "find -O3 ~/.ssh -delete",
            "mv -t/tmp/gone ~/.ssh",
            "echo ~/.ssh | xargs rm -rf",
            "xargs rm -rf <<< ~/.ssh",
            "truncate -s 0 ~/.ssh/authorized_keys",
            ": > ~/.ssh/id_rsa",
            "cp /dev/null ~/.ssh/id_rsa",
            "python3 -c \"import shutil; shutil.rmtree('/home/dev/.ssh')\"",
            "perl -e 'unlink \"/home/dev/.ssh/id_rsa\"'",
        ] {
            assert!(credential_store_delete(&bash(command)), "{command}");
        }
        let ps = |command: &str| ToolCall {
            provider: "openai".into(),
            call_id: "t-ps".into(),
            name: "powershell".into(),
            arguments: json!({ "command": command }),
            index: None,
        };
        for command in [
            r"Remove-Item -Recurse -Force $env:USERPROFILE\.ssh",
            r"Move-Item $HOME\.aws C:\Temp\gone",
            r"Clear-Content $env:USERPROFILE\.ssh\authorized_keys",
        ] {
            assert!(credential_store_delete(&ps(command)), "{command}");
        }
        assert!(!credential_store_delete(&ps(
            r"Remove-Item -Recurse C:\src\app\dist"
        )));
        for command in [
            "rm -rf /tmp/x",
            "rm -rf ~/projects/.ssh-notes.md",
            "ls ~/.ssh",
            "rm -rf ./build",
            "rm -rf home/dev",
            "rm -rf root",
            "rm -rf home/dev/project",
            "rm -rf users/alice/build",
            "cat ~/.ssh/id_rsa",
        ] {
            assert!(!credential_store_delete(&bash(command)), "{command}");
        }
    }

    #[test]
    fn reason_matching_follows_decorations_and_composites() {
        assert!(is_credential_store_delete_reason("credential_store_delete"));
        assert!(is_credential_store_delete_reason(
            "credential_store_delete [inside sudo]"
        ));
        assert!(is_credential_store_delete_reason(
            "rm_rf_system; credential_store_delete"
        ));
        assert!(!is_credential_store_delete_reason(
            "credential_store_deleted"
        ));
        assert!(!is_credential_store_delete_reason("rm_rf_system"));
    }

    /// The engine flags it under its own name (ahead of `rm_rf_system`), and
    /// `heuristics.pattern_tiers` still decides: `block` denies, `off` leaves
    /// only the ordinary rows.
    #[test]
    fn engine_flags_it_and_tier_overrides_apply() {
        use crate::config::heuristics::PatternTier;
        use crate::heuristic::HeuristicEngine;
        use crate::types::HeuristicVerdict;
        let call = bash("rm -rf ~/.ssh");
        assert_eq!(
            HeuristicEngine::new().evaluate(&call),
            HeuristicVerdict::Flag(CREDENTIAL_STORE_DELETE.into())
        );
        let tiers = |tier| {
            HeuristicEngine::with_tier_overrides(
                [(CREDENTIAL_STORE_DELETE.to_string(), tier)]
                    .into_iter()
                    .collect(),
            )
        };
        assert!(matches!(
            tiers(PatternTier::Block).evaluate(&call),
            HeuristicVerdict::Block(reason) if is_credential_store_delete_reason(&reason)
        ));
        assert!(matches!(
            tiers(PatternTier::Off).evaluate(&call),
            HeuristicVerdict::Flag(reason) if !is_credential_store_delete_reason(&reason)
        ));
    }

    #[test]
    fn h21_02_windows_and_powershell_delete_bypasses_are_caught() {
        let ps = |command: &str| ToolCall {
            provider: "openai".into(),
            call_id: "h21-02-ps".into(),
            name: "powershell".into(),
            arguments: json!({ "command": command }),
            index: None,
        };
        let cmd = |command: &str| ToolCall {
            provider: "openai".into(),
            call_id: "h21-02-cmd".into(),
            name: "cmd".into(),
            arguments: json!({ "command": command }),
            index: None,
        };

        for command in [
            // 1. && / || / & / block delimiters
            r"echo ok && Remove-Item $env:USERPROFILE\.ssh\id_rsa",
            r"false || ri ~/.ssh/id_rsa",
            r"if ($true) { ri ~/.ssh/id_rsa }",
            r"& Remove-Item $env:USERPROFILE\.aws\credentials",
            // 2. PowerShell backtick escapes
            r"R`emove-Item $env:USERPROFILE\.s`sh\id_rsa",
            // 3. Move-Item / Rename-Item with -Destination before -Path
            r"Move-Item -Destination C:\tmp\x -Path C:\Users\u\.ssh\id_rsa",
            r"Move-Item -Destination:C:\tmp\x -LiteralPath:C:\Users\u\.aws\credentials",
            r"Rename-Item C:\Users\u\.ssh\id_rsa id_rsa.bak",
            // 4. Nested pwsh -Command / cmd /c
            r#"pwsh -Command "Remove-Item -Force $env:USERPROFILE\.ssh\id_rsa""#,
            r#"powershell -c "ri ~/.aws""#,
            r#"cmd /s /c "del/f/q %USERPROFILE%\.ssh\id_rsa""#,
        ] {
            assert!(
                credential_store_delete(&ps(command)),
                "H21-02 expected PS delete match for: {command}"
            );
        }

        for command in [
            // 5. cmd & / && / caret escapes / attached DOS /flags / nested cmd /c
            r"echo ok & del %USERPROFILE%\.ssh\id_rsa",
            r"echo ok && d^el %USERPROFILE%\.s^sh\id_rsa",
            r"del/q %USERPROFILE%\.ssh\id_rsa",
            r"del/f/q C:\Users\u\.aws\credentials",
            r"erase/q %USERPROFILE%\.ssh\id_ed25519",
            r"rd/s/q %USERPROFILE%\.aws",
            r"rmdir/s/q C:\Users\u\.kube",
            r"ren %USERPROFILE%\.aws\credentials creds.bak",
            r#"cmd /c "del/q %USERPROFILE%\.ssh\id_rsa""#,
            r#"cmd /s /c (del %USERPROFILE%\.ssh\id_rsa)"#,
        ] {
            assert!(
                credential_store_delete(&cmd(command)),
                "H21-02 expected cmd delete match for: {command}"
            );
        }

        for benign in [
            r"echo ok && Remove-Item C:\src\app\dist",
            r"Move-Item -Destination C:\tmp\out -Path C:\src\app\build.log",
            r"del/q C:\temp\scratch.tmp",
            r"rd/s/q C:\src\app\target",
        ] {
            assert!(
                !credential_store_delete(&ps(benign)) && !credential_store_delete(&cmd(benign)),
                "H21-02 unexpected match for benign Windows delete: {benign}"
            );
        }
    }
}
