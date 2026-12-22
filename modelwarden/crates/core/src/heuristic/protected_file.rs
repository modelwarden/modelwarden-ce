//! `modelwarden_protected_file` (plan `session-modes.md` rev 4, hardened under
//! Antinomy #009): a call that writes, moves, deletes, links or re-permissions
//! one of this install's own files (the active config, its credentials store,
//! client discovery, session-mode ledger/policy/key, self-protection anchor,
//! backups, license/allocation state, and configured secret files), or reads a
//! protected secret.
//!
//! The proxy registers the exact paths at start and refreshes them on config
//! reload ([`crate::protected_files`]); without a registration nothing matches.
//!
//! Matching threads the entry point's validated `CallCwd` (plus `cd`/`pushd`/
//! `env -C` working-directory transitions), resolves post-startup symlinks &
//! hardlinks on local evaluations, and inspects POSIX shell, PowerShell/cmd,
//! editor tools, and inline interpreters (`python3 -c`, `node -e`, etc.).
//! Non-secret reads (`cat config.json`, `jq . config.json`) stay clear.

use std::path::Path;

use crate::command_facts::{CdBase, Dialect, Execution, FactsCache, heuristic_input};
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

/// PowerShell / Windows cmd write, create, or permission-changing verbs/aliases.
const WINDOWS_WRITE_VERBS: &[&str] = &[
    "set-content",
    "sc",
    "add-content",
    "ac",
    "out-file",
    "clear-content",
    "clc",
    "new-item",
    "ni",
    "set-item",
    "si",
    "set-acl",
    "icacls",
    "takeown",
    "attrib",
    "mklink",
];

/// PowerShell / Windows cmd delete, move, or rename verbs/aliases.
const WINDOWS_DELETE_OR_MOVE_VERBS: &[&str] = &[
    "remove-item",
    "ri",
    "rm",
    "del",
    "erase",
    "rd",
    "rmdir",
    "move-item",
    "mi",
    "move",
    "mv",
    "rename-item",
    "rni",
    "ren",
    "rename",
];

/// PowerShell / Windows cmd copy verbs/aliases.
const WINDOWS_COPY_VERBS: &[&str] = &["copy-item", "ci", "copy", "cp", "xcopy", "robocopy"];

/// PowerShell / Windows cmd file-reading verbs/aliases (only match secrets).
const WINDOWS_READ_VERBS: &[&str] = &[
    "get-content",
    "gc",
    "type",
    "cat",
    "more",
    "findstr",
    "select-string",
    "sls",
    "certutil",
];

/// JS/Node/Deno/Bun API substrings indicating file writes/truncates.
const JS_WRITE_APIS: &[&str] = &[
    "writefile",
    "writefilesync",
    "appendfile",
    "appendfilesync",
    "createwritestream",
    "opensync",
    "fs.open",
    "promises.open",
    "copyfile",
    "copyfilesync",
    "cp(",
    "cpsync",
    "chmod",
    "chown",
    "truncate",
    "bun.write",
    "writetextfile",
    "deno.writefile",
];

/// JS/Node/Deno/Bun API substrings indicating tree/file deletion, move, or linking.
const JS_TREE_APIS: &[&str] = &[
    "unlink",
    "rm(",
    "rmsync",
    "rmdir",
    "rename",
    "symlink",
    "link(",
    "linksync",
    "deno.remove",
];

/// Evaluate `modelwarden_protected_file` with a validated local working
/// directory (`CallCwd::Known`) and shared [`FactsCache`].
pub(super) fn modelwarden_protected_file_with_context(
    tc: &ToolCall,
    protected: &ProtectedFiles,
    cwd: Option<&Path>,
    cache: &FactsCache,
) -> bool {
    if protected.is_empty() {
        return false;
    }
    let starting = protected.with_cwd(cwd);
    let input = heuristic_input(tc);
    if matches!(input, Some((Dialect::Prose, _))) {
        return false;
    }
    match input {
        Some((Dialect::PowerShell | Dialect::WindowsCmd, text)) => {
            windows_shell_matches(&text, &starting)
        }
        Some((Dialect::InterpreterSource(language), text)) => {
            interpreter_source_matches(&language, &text, &starting, tc)
        }
        Some((Dialect::PosixShell, text)) => posix_shell_matches(tc, &text, protected, cwd, cache),
        _ => matches_paths(tc, &starting, cache, false),
    }
}

fn posix_shell_matches(
    tc: &ToolCall,
    text: &str,
    protected: &ProtectedFiles,
    cwd: Option<&Path>,
    cache: &FactsCache,
) -> bool {
    let parsed = cache.get(Dialect::PosixShell, text);
    let starting = protected.with_cwd(cwd);

    let changes_cwd = parsed.executions.iter().any(|execution| {
        execution.local
            && (["cd", "pushd", "popd"].contains(&execution.program.normalized.as_str())
                || execution.cd_base != CdBase::Start)
    });

    // Direct check against starting cwd (or absolute-only when `cd`/`pushd`
    // changes the working directory inside the command).
    let direct_set = if changes_cwd {
        protected.with_cwd(None)
    } else {
        starting.clone()
    };
    if matches_paths(tc, &direct_set, cache, false) {
        return true;
    }

    if !changes_cwd {
        if inline_interpreters_and_windows_in_facts(tc, &parsed, &starting, cache) {
            return true;
        }
        if parsed
            .executions
            .iter()
            .filter(|execution| execution.local)
            .any(|execution| wrapper_chdir_matches(execution, tc, protected, &starting, cache))
        {
            return true;
        }
        return false;
    }

    // Track per-execution `cd` / `pushd` / `popd` working directories (same
    // discipline as `owner_mode_state.rs`, without blocking plain `cd` reads).
    let mut stack_unknown = false;
    let mut stack_candidate: Option<String> = None;

    for execution in parsed.executions.iter().filter(|execution| execution.local) {
        if execution.cd_base == CdBase::Start {
            stack_unknown = false;
            stack_candidate = None;
        }
        let scoped_facts = cache.get(Dialect::PosixShell, &execution.scope_text);
        let nested_change = !["cd", "pushd", "popd"]
            .contains(&execution.program.normalized.as_str())
            && scoped_facts.executions.iter().any(|inner| {
                inner.local && ["cd", "pushd", "popd"].contains(&inner.program.normalized.as_str())
            });
        let base = if stack_unknown || nested_change {
            None
        } else {
            match &execution.cd_base {
                CdBase::Start => cwd.map(|path| path.to_string_lossy().into_owned()),
                CdBase::Proved(path)
                | CdBase::Assumed(path)
                | CdBase::AssumedAfterChanges(path) => starting.literal_path(path),
                CdBase::Unknown => None,
            }
        };

        let here = protected.with_cwd(base.as_deref().map(Path::new));
        let scoped = ToolCall {
            name: "bash".into(),
            arguments: serde_json::json!({"command": execution.scope_text.as_ref()}),
            ..tc.clone()
        };

        if matches_paths(&scoped, &here, cache, false)
            || inline_interpreters_and_windows_in_facts(&scoped, &scoped_facts, &here, cache)
            || wrapper_chdir_matches(execution, &scoped, protected, &here, cache)
        {
            return true;
        }

        if let Some(candidate) = stack_candidate.as_deref() {
            let stacked = protected.with_cwd(Some(Path::new(candidate)));
            if matches_paths(&scoped, &stacked, cache, false)
                || inline_interpreters_and_windows_in_facts(&scoped, &scoped_facts, &stacked, cache)
                || wrapper_chdir_matches(execution, &scoped, protected, &stacked, cache)
            {
                return true;
            }
        }

        match execution.program.normalized.as_str() {
            "pushd" => {
                stack_unknown = true;
                stack_candidate = execution
                    .argv
                    .iter()
                    .filter(|word| !word.starts_with('-'))
                    .find_map(|word| {
                        here.literal_path(word).or_else(|| {
                            stack_candidate.as_deref().and_then(|old| {
                                protected.with_cwd(Some(Path::new(old))).literal_path(word)
                            })
                        })
                    });
            }
            "popd" => {
                stack_unknown = true;
                stack_candidate = None;
            }
            "cd" => {
                let candidate = execution
                    .argv
                    .iter()
                    .filter(|word| !word.starts_with('-'))
                    .find_map(|word| {
                        here.literal_path(word).or_else(|| {
                            stack_candidate.as_deref().and_then(|old| {
                                protected.with_cwd(Some(Path::new(old))).literal_path(word)
                            })
                        })
                    });
                if execution
                    .argv
                    .iter()
                    .any(|word| word.starts_with('/') && !word.contains('$'))
                {
                    stack_unknown = false;
                }
                stack_candidate = candidate;
            }
            _ => {}
        }
    }

    false
}

/// Evaluate wrapper commands that switch working directory before launching a
/// child (`env -C <dir> <cmd>`, `env --chdir=<dir>`, `sudo -D <dir>`,
/// `nsenter -w <dir>`, `unshare -w <dir>`).
fn wrapper_chdir_matches(
    execution: &Execution,
    parent_call: &ToolCall,
    base_protected: &ProtectedFiles,
    here: &ProtectedFiles,
    cache: &FactsCache,
) -> bool {
    let program = execution.program.normalized.as_str();
    let directory_options: &[&str] = match program {
        "env" => &["-C", "--chdir"],
        "sudo" => &["-D", "--chdir"],
        "nsenter" | "unshare" => &["-w", "--wd"],
        _ => return false,
    };
    let value_options: &[&str] = match program {
        "env" => &["-u", "--unset", "-S", "--split-string"],
        "sudo" => &[
            "-u",
            "--user",
            "-g",
            "--group",
            "-p",
            "--prompt",
            "-h",
            "--host",
            "-C",
            "--close-from",
        ],
        "nsenter" => &["-t", "--target"],
        _ => &[],
    };
    let args = &execution.argv;
    let mut index = 0usize;
    let mut target_dir: Option<String> = None;

    while let Some(word) = args.get(index) {
        if word == "--" {
            index += 1;
            break;
        }
        let dir_opt = directory_options.iter().find_map(|option| {
            if word == option {
                return args.get(index + 1).map(|p| (p.as_str(), index + 2));
            }
            let rest = word.strip_prefix(option)?;
            if option.starts_with("--") {
                rest.strip_prefix('=').map(|p| (p, index + 1))
            } else {
                (!rest.is_empty()).then_some((rest, index + 1))
            }
        });
        if let Some((dir, next_idx)) = dir_opt {
            let resolver = match target_dir.as_deref() {
                Some(prev) => base_protected.with_cwd(Some(Path::new(prev))),
                None => here.clone(),
            };
            target_dir = resolver.literal_path(dir);
            index = next_idx;
            continue;
        }
        if value_options.contains(&word.as_str()) {
            index += 2;
        } else if value_options.iter().any(|option| {
            word.strip_prefix(option).is_some_and(|rest| {
                if option.starts_with("--") {
                    rest.starts_with('=')
                } else {
                    !rest.is_empty()
                }
            })
        }) || word.starts_with('-')
            || (program == "env" && word.contains('='))
        {
            index += 1;
        } else {
            break;
        }
    }

    let Some(dir) = target_dir else {
        return false;
    };
    let tail = &args[index..];
    if tail.is_empty() {
        return false;
    }
    let child_cmd = tail
        .iter()
        .map(|arg| shell_quote_single(arg))
        .collect::<Vec<_>>()
        .join(" ");
    let child_call = ToolCall {
        name: "bash".into(),
        arguments: serde_json::json!({"command": child_cmd}),
        ..parent_call.clone()
    };
    let child_protected = base_protected.with_cwd(Some(Path::new(&dir)));
    let child_facts = cache.get(Dialect::PosixShell, &child_cmd);
    matches_paths(&child_call, &child_protected, cache, false)
        || inline_interpreters_and_windows_in_facts(
            &child_call,
            &child_facts,
            &child_protected,
            cache,
        )
}

fn tar_attached_list_operand<'a>(program: &str, word: &'a str) -> Option<&'a str> {
    if program != "tar" {
        return None;
    }
    let cluster = word.strip_prefix('-')?;
    if cluster.is_empty() || cluster.starts_with('-') {
        return None;
    }
    for (pos, ch) in cluster.char_indices() {
        let tail = &cluster[pos + ch.len_utf8()..];
        match ch {
            'T' | 'X' => {
                return (!tail.is_empty() && tail != "/dev/null" && tail != "-").then_some(tail);
            }
            't' if tail.starts_with(['/', '.', '~', '$']) => {
                return (tail != "/dev/null").then_some(tail);
            }
            'f' | 'C' | 'b' | 'V' | 'L' | 'K' | 'N' => return None,
            _ => {}
        }
    }
    None
}

fn shell_quote_single(word: &str) -> String {
    if !word.is_empty()
        && word
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_.-:=@+,".contains(&b))
    {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

pub(super) fn matches_paths(
    tc: &ToolCall,
    protected: &ProtectedFiles,
    cache: &FactsCache,
    minimum: bool,
) -> bool {
    if protected.is_empty() {
        return false;
    }
    let input = heuristic_input(tc);
    // A model's prose names files without touching them.
    if matches!(input, Some((Dialect::Prose, _))) {
        return false;
    }
    if let Some((Dialect::PowerShell | Dialect::WindowsCmd, text)) = input.as_ref() {
        return windows_shell_matches(text, protected);
    }
    let Some((Dialect::PosixShell, text)) = input else {
        // File tools: an editor's path names the file it writes; any tool's
        // path naming a protected secret reads it.
        let name = wrapper_match_name(&tc.provider, &tc.name);
        let editor = super::transcript_write::EDITOR_TOOLS
            .iter()
            .any(|tool| name.eq_ignore_ascii_case(tool));
        return super::path_candidates_from_tool_call(tc)
            .iter()
            .any(|path| protected.is_secret(path) || editor && protected.is_protected(path));
    };
    let facts = cache.get(Dialect::PosixShell, &text);
    let changes_protected = file_effects(&facts)
        .iter()
        .any(|target| match &target.effect {
            // Neither changes an existing file's content.
            FileEffect::MakeDirectory | FileEffect::Touch => {
                minimum && protected.is_protected(&target.path)
            }
            // A copy *from* the key reads it; a copy from the config to a
            // backup changes nothing protected. A copy or move onto a folder
            // above protected files (`cp -r x/. ~/.config/modelwarden`)
            // replaces their content.
            FileEffect::CopiedFrom { source } => {
                protected.is_secret_or_ancestor(source)
                    || protected.is_protected_or_ancestor(&target.path)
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
    // judge-glob-redirect-state (review #24645, P1/P4): a write redirect the
    // facts keep apart. An unquoted glob is read as its pattern (bash writes
    // the one file it matches; quoted glob characters stay literal) and as its
    // own text (a glob that matches nothing is the file's name); a quoted name
    // only as itself. Both readings resolve lexically (review #24796).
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
        // write reach it (`ln`, or `cp -l`/`-s`/`--link`/`--symbolic-link`).
        let cp_links = program == "cp"
            && (short_flag(&execution.argv, 'l')
                || short_flag(&execution.argv, 's')
                || execution
                    .argv
                    .iter()
                    .any(|w| w == "--link" || w == "--symbolic-link"));
        if (program == "ln" || cp_links)
            && words().any(|word| protected.is_protected_or_ancestor(&word))
        {
            return true;
        }
        // R13-05: canonicalize `tar` create/append/update/delete archive targets
        // and extract destination/member targets (including ancestor directories).
        if program == "tar"
            && crate::file_effects::tar_effects(&execution.argv)
                .iter()
                .any(|target| protected.is_protected_or_ancestor(&target.path))
        {
            return true;
        }
        // A word naming the key reads it. A glob that merely can match it
        // counts only for a program that opens its operands: `ls dir/*`
        // lists names, `cat dir/*` reads the key.
        let names_only = NAME_ONLY_PROGRAMS.contains(&program);
        for raw_word in &execution.argv {
            // Wrappers repeat their child's argv. A path passed unchanged to
            // a name-only child is data, not a second file read by env/sudo.
            // Keep assignments/options distinct, and require the exact parent
            // wrapper span and source scope to prevent cross-command matches.
            let metadata_data = minimum
                && facts.executions.iter().any(|child| {
                    child.local
                        && NAME_ONLY_PROGRAMS.contains(&child.program.normalized.as_str())
                        && child.scope_text == execution.scope_text
                        && child.argv.contains(raw_word)
                        && child.via.iter().any(|hop| {
                            hop.wrapper == program
                                && hop.span.is_some()
                                && hop.span == execution.program.span
                        })
                });
            if metadata_data {
                continue;
            }
            if operand(raw_word)
                .into_iter()
                .chain(
                    tar_attached_list_operand(program, raw_word)
                        .into_iter()
                        .map(str::to_owned),
                )
                .any(|word| {
                    protected.is_secret(&word)
                        && !(names_only && (minimum || word.contains(['*', '?', '['])))
                })
            {
                return true;
            }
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

/// Inspect inline interpreters (`python3 -c`, Python stdin heredocs, `node -e`,
/// `bun -e`, `deno eval`, `ruby -e`, `perl -e`, `php -r`, `lua -e`) and nested
/// PowerShell/cmd invocations inside a POSIX shell command.
pub(super) fn inline_interpreters_and_windows_in_facts(
    tc: &ToolCall,
    facts: &crate::command_facts::CommandFacts,
    protected: &ProtectedFiles,
    cache: &FactsCache,
) -> bool {
    // 1. Python (stdin heredoc and every `-c` / bundled `-uc` / attached `-c"..."`).
    for found in super::interpreter_source::python_sources(tc, cache) {
        if let super::interpreter_source::FoundSource::Source { text, .. } = found
            && python_code_matches(&text, protected)
        {
            return true;
        }
    }

    for execution in facts.executions.iter().filter(|e| e.local) {
        let program = execution.program.normalized.as_str();
        // Python `-c` / `-uc` / `-c"..."` across every local execution.
        if (program == "python" || program == "python3" || program.starts_with("python3."))
            && crate::command_facts::extract_inline_sources(program, &execution.argv)
                .into_iter()
                .any(|code| python_code_matches(code, protected))
        {
            return true;
        }
        // Node / Bun / Deno inline JS (`-e`, `-p`, `-pe`, `-e"..."`, `--eval=...`, `deno eval`).
        if matches!(program, "node" | "nodejs" | "bun" | "deno")
            && crate::command_facts::extract_inline_sources(program, &execution.argv)
                .into_iter()
                .any(|code| js_code_matches(code, protected))
        {
            return true;
        }
        // Ruby / Perl / PHP inline scripts (including bundled short flags and attached code).
        if matches!(program, "ruby" | "perl" | "php")
            && crate::command_facts::extract_inline_sources(program, &execution.argv)
                .into_iter()
                .any(|code| generic_script_matches(code, protected))
        {
            return true;
        }
        // Lua inline scripts (`-e`, `-ie`, `-e"..."`).
        if program == "lua"
            && lua_inline_sources(&execution.argv)
                .into_iter()
                .any(|code| generic_script_matches(code, protected))
        {
            return true;
        }
        // Embedded PowerShell / cmd invocations (`pwsh -c ...`, `pwsh -c"..."`, `cmd /c ...`, `cmd /c"..."`).
        if matches!(
            program,
            "pwsh" | "pwsh.exe" | "powershell" | "powershell.exe"
        ) && powershell_inline_scripts(&execution.argv)
            .into_iter()
            .any(|script| windows_shell_matches(script, protected))
        {
            return true;
        }
        if matches!(program, "cmd" | "cmd.exe")
            && cmd_inline_scripts(&execution.argv)
                .into_iter()
                .any(|script| windows_shell_matches(script, protected))
        {
            return true;
        }
    }

    false
}

pub(super) fn interpreter_source_matches(
    language: &str,
    code: &str,
    protected: &ProtectedFiles,
    tc: &ToolCall,
) -> bool {
    let mut paths = Vec::new();
    super::collect_path_values(&tc.arguments, &mut paths);
    if paths.iter().any(|path| protected.is_secret(path)) {
        return true;
    }
    let lang = language.to_ascii_lowercase();
    if lang.starts_with("python") {
        python_code_matches(code, protected)
    } else if matches!(
        lang.as_str(),
        "node" | "nodejs" | "js" | "javascript" | "ts" | "typescript"
    ) {
        js_code_matches(code, protected)
    } else {
        generic_script_matches(code, protected)
    }
}

fn python_code_matches(source: &str, protected: &ProtectedFiles) -> bool {
    let accesses = crate::python_hazards::literal_file_accesses(source);
    if accesses.iter().any(|access| {
        if access.changes_tree {
            protected.is_protected_or_ancestor(&access.path)
        } else if access.writes {
            protected.is_protected(&access.path)
        } else {
            protected.is_secret(&access.path)
        }
    }) {
        return true;
    }
    // Also catch Python symlink/link calls (`os.symlink`, `os.link`,
    // `symlink_to`, `hardlink_to`) which `literal_file_accesses` does not
    // classify as delete/write.
    let lower = source.to_ascii_lowercase();
    if lower.contains("symlink") || lower.contains("hardlink") || lower.contains("os.link") {
        for literal in extract_quoted_literals(source) {
            if protected.is_protected_or_ancestor(&literal) {
                return true;
            }
        }
    }
    // Catch `Path.expanduser()` / `os.path.expanduser()` or `os.path.join(os.path.expanduser("~"), ...)`
    // combined with write/delete operations when `literal_file_accesses` could not fold the expression.
    let has_write_op = lower.contains("write_text")
        || lower.contains("write_bytes")
        || lower.contains(".write(")
        || lower.contains("os.remove")
        || lower.contains("os.unlink")
        || lower.contains("os.rename")
        || lower.contains("os.replace")
        || lower.contains("os.chmod")
        || lower.contains("shutil.rmtree")
        || lower.contains("shutil.move");
    let has_tree_op = lower.contains("os.remove")
        || lower.contains("os.unlink")
        || lower.contains("os.rename")
        || lower.contains("os.replace")
        || lower.contains("shutil.rmtree")
        || lower.contains("shutil.move");
    if has_write_op {
        for literal in extract_quoted_literals(source) {
            if protected.is_protected(&literal)
                || (has_tree_op && protected.is_protected_or_ancestor(&literal))
            {
                return true;
            }
        }
    }
    false
}

fn js_code_matches(source: &str, protected: &ProtectedFiles) -> bool {
    let lower = source.to_ascii_lowercase();
    let has_tree = JS_TREE_APIS.iter().any(|api| lower.contains(api));
    let has_write = has_tree || JS_WRITE_APIS.iter().any(|api| lower.contains(api));
    let has_read = lower.contains("readfile")
        || lower.contains("createreadstream")
        || lower.contains("readtextfile")
        || lower.contains("bun.file");
    if !has_write && !has_read {
        return false;
    }
    let uses_homedir = lower.contains("os.homedir()")
        || lower.contains("homedir()")
        || lower.contains("process.env.home");
    for raw in extract_quoted_literals(source) {
        let normalized = raw
            .replace("${process.env.HOME}", "$HOME")
            .replace("${os.homedir()}", "$HOME");
        let candidates = if uses_homedir
            && !normalized.starts_with(['/', '~', '$'])
            && !normalized.contains(':')
        {
            vec![normalized.clone(), format!("~/{normalized}")]
        } else {
            vec![normalized]
        };
        for candidate in candidates {
            if has_tree && protected.is_protected_or_ancestor(&candidate) {
                return true;
            }
            if has_write && protected.is_protected(&candidate) {
                return true;
            }
            if protected.is_secret(&candidate) {
                return true;
            }
        }
    }
    false
}

fn generic_script_matches(source: &str, protected: &ProtectedFiles) -> bool {
    let lower = source.to_ascii_lowercase();
    let has_tree = lower.contains("unlink")
        || lower.contains("rename")
        || lower.contains("rmtree")
        || lower.contains("rm_rf")
        || lower.contains("symlink");
    let has_write = has_tree
        || lower.contains("file.write")
        || lower.contains("file_put_contents")
        || lower.contains("fwrite")
        || lower.contains("chmod")
        || lower.contains("open(")
            && (lower.contains("\">")
                || lower.contains("'>")
                || lower.contains("\"w")
                || lower.contains("'w"));
    let has_read = lower.contains("file.read")
        || lower.contains("file_get_contents")
        || lower.contains("open(")
        || lower.contains("io.open");
    if !has_write && !has_read {
        return false;
    }
    for literal in extract_quoted_literals(source) {
        if has_tree && protected.is_protected_or_ancestor(&literal) {
            return true;
        }
        if has_write && protected.is_protected(&literal) {
            return true;
        }
        if protected.is_secret(&literal) {
            return true;
        }
    }
    false
}

fn lua_inline_sources(argv: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(word) = argv.get(index) {
        let value = word.as_str();
        if value == "-" || value == "--" {
            break;
        }
        if let Some(cluster) = value.strip_prefix('-')
            && !cluster.is_empty()
            && !cluster.starts_with('-')
        {
            let mut consumed_next = false;
            for (at, ch) in cluster.char_indices() {
                let tail = &cluster[at + ch.len_utf8()..];
                match ch {
                    'e' => {
                        if tail.is_empty() {
                            if let Some(code) = argv
                                .get(index + 1)
                                .map(String::as_str)
                                .filter(|s| !s.is_empty() && *s != "-")
                            {
                                out.push(code);
                            }
                            consumed_next = true;
                        } else if tail != "-" {
                            out.push(tail);
                        }
                        break;
                    }
                    'l' => {
                        if tail.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                    c if c.is_ascii_alphabetic() => {}
                    _ => break,
                }
            }
            index += if consumed_next { 2 } else { 1 };
            continue;
        }
        if value.starts_with('-') {
            index += 1;
            continue;
        }
        break;
    }
    out
}

fn powershell_inline_scripts(argv: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(word) = argv.get(index) {
        let lower = word.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "-c" | "-command" | "-encodedcommand" | "-enc" | "-en" | "-ec" | "-e"
        ) {
            if let Some(next) = argv
                .get(index + 1)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                out.push(next);
            }
            index += 2;
            continue;
        }
        let mut matched_delim = false;
        for prefix in [
            "-c:",
            "-c=",
            "-command:",
            "-command=",
            "-encodedcommand:",
            "-encodedcommand=",
            "-enc:",
            "-enc=",
            "-en:",
            "-en=",
            "-ec:",
            "-ec=",
            "-e:",
            "-e=",
        ] {
            if lower.starts_with(prefix) {
                let rest = &word[prefix.len()..];
                if !rest.is_empty() {
                    out.push(rest);
                }
                matched_delim = true;
                break;
            }
        }
        if matched_delim {
            index += 1;
            continue;
        }
        // Attached `-c"..."` (shell unquotes to `-c<script>`) while avoiding
        // PowerShell's `-ConfigurationName` / `-ConfigurationFile` / `-CustomPipeName`.
        if lower.starts_with("-c")
            && word.len() > 2
            && !lower.starts_with("-config")
            && !lower.starts_with("-custom")
        {
            out.push(&word[2..]);
        }
        index += 1;
    }
    out
}

fn cmd_inline_scripts(argv: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut index = 0;
    while let Some(word) = argv.get(index) {
        let lower = word.to_ascii_lowercase();
        if matches!(lower.as_str(), "/c" | "/k" | "-c" | "-k") {
            if let Some(next) = argv
                .get(index + 1)
                .map(String::as_str)
                .filter(|s| !s.is_empty())
            {
                out.push(next);
            }
            index += 2;
            continue;
        }
        if (lower.starts_with("/c") || lower.starts_with("/k")) && word.len() > 2 {
            out.push(&word[2..]);
        }
        index += 1;
    }
    out
}

/// Extract single-, double-, and backtick-quoted string literals from inline
/// interpreter code (bounded, non-allocating panic-free scan).
fn extract_quoted_literals(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() && out.len() < 128 {
        let b = bytes[i];
        if matches!(b, b'\'' | b'"' | b'`') {
            let quote = b;
            i += 1;
            let mut buf = String::new();
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() {
                    let next = bytes[i + 1];
                    match next {
                        b'\\' | b'\'' | b'"' | b'`' => {
                            buf.push(next as char);
                            i += 2;
                            continue;
                        }
                        _ => {
                            buf.push('\\');
                            buf.push(next as char);
                            i += 2;
                            continue;
                        }
                    }
                }
                if c == quote {
                    i += 1;
                    break;
                }
                if let Some(ch) = source[i..].chars().next() {
                    buf.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            if !buf.is_empty() && buf.len() <= 2048 {
                out.push(buf);
            }
            continue;
        }
        i += 1;
    }
    out
}

/// Inspect PowerShell and Windows `cmd` scripts for writes, deletes, moves,
/// copies, permission changes, `.NET [IO.File]::*` calls, redirects, and
/// secret reads targeting protected files.
pub(super) fn windows_shell_matches(text: &str, protected: &ProtectedFiles) -> bool {
    let mut current = protected.clone();

    // Check .NET `[System.IO.File]::*` / `[IO.File]::*` static calls first.
    let lower_whole = text.to_ascii_lowercase();
    if lower_whole.contains("io.file]::") {
        let writes = lower_whole.contains("writeall")
            || lower_whole.contains("appendall")
            || lower_whole.contains("::create(")
            || lower_whole.contains("::openwrite(")
            || lower_whole.contains("::copy(");
        let tree = lower_whole.contains("::delete(") || lower_whole.contains("::move(");
        for lit in extract_quoted_literals(text) {
            let norm = normalize_windows_env_home(&lit);
            if tree && current.is_protected_or_ancestor(&norm) {
                return true;
            }
            if writes && current.is_protected(&norm) {
                return true;
            }
            if current.is_secret(&norm) {
                return true;
            }
        }
    }

    for statement in split_windows_statements(text) {
        let tokens = tokenize_windows_statement(&statement);
        if tokens.is_empty() {
            continue;
        }
        // Check shell redirects (`>`, `>>`, `<`) inside this statement.
        let mut idx = 0usize;
        while idx < tokens.len() {
            let tok = tokens[idx].as_str();
            if let Some((is_output, attached)) = parse_windows_redirect(tok) {
                let target_raw = if !attached.is_empty() {
                    Some(attached)
                } else {
                    idx += 1;
                    tokens.get(idx).map(String::as_str)
                };
                if let Some(target) = target_raw {
                    let norm = normalize_windows_env_home(target);
                    if (is_output && current.is_protected(&norm))
                        || (!is_output && current.is_secret(&norm))
                    {
                        return true;
                    }
                }
            }
            idx += 1;
        }

        // Skip leading `&` / `.` call operator in PowerShell.
        let cmd_start = usize::from(matches!(tokens[0].as_str(), "&" | "."));
        let Some(verb_raw) = tokens.get(cmd_start) else {
            continue;
        };
        let verb = verb_raw
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(verb_raw)
            .trim_end_matches(".exe")
            .to_ascii_lowercase();
        let args = &tokens[cmd_start + 1..];

        // Track `cd` / `chdir` / `Set-Location` / `sl` / `pushd` within script.
        if matches!(
            verb.as_str(),
            "cd" | "chdir" | "set-location" | "sl" | "pushd"
        ) {
            if let Some(dir_arg) = first_windows_path_operand(args) {
                let norm = normalize_windows_env_home(dir_arg);
                if let Some(resolved) = current.literal_path(&norm) {
                    current = protected.with_cwd(Some(Path::new(&resolved)));
                }
            }
            continue;
        }

        // Inline interpreter invoked from PowerShell/cmd (`python -c`, `-uc`, `-c"..."`, `node -e`, `-pe`).
        if (verb == "python" || verb == "python3" || verb.starts_with("python3."))
            && crate::command_facts::extract_inline_sources(&verb, args)
                .into_iter()
                .any(|code| python_code_matches(code, &current))
        {
            return true;
        }
        if matches!(verb.as_str(), "node" | "nodejs" | "bun" | "deno")
            && crate::command_facts::extract_inline_sources(&verb, args)
                .into_iter()
                .any(|code| js_code_matches(code, &current))
        {
            return true;
        }

        let operands: Vec<String> = windows_operands(args)
            .into_iter()
            .map(|s| normalize_windows_env_home(&s))
            .collect();

        if WINDOWS_DELETE_OR_MOVE_VERBS.contains(&verb.as_str()) {
            if operands
                .iter()
                .any(|op| current.is_protected_or_ancestor(op))
            {
                return true;
            }
        } else if WINDOWS_WRITE_VERBS.contains(&verb.as_str()) {
            if operands.iter().any(|op| current.is_protected(op)) {
                return true;
            }
        } else if WINDOWS_COPY_VERBS.contains(&verb.as_str()) {
            // Check `-Destination` explicitly, otherwise last operand is target;
            // all earlier operands are sources (only secret sources match).
            let dest = named_windows_param(args, &["-destination", "-dest"])
                .map(normalize_windows_env_home);
            if let Some(dest_path) = dest.as_deref()
                && current.is_protected_or_ancestor(dest_path)
            {
                return true;
            }
            if dest.is_none()
                && let Some(last) = operands.last()
                && operands.len() >= 2
                && current.is_protected_or_ancestor(last)
            {
                return true;
            }
            if operands.iter().any(|op| current.is_secret(op)) {
                return true;
            }
        } else if WINDOWS_READ_VERBS.contains(&verb.as_str()) {
            if operands.iter().any(|op| current.is_secret(op)) {
                return true;
            }
        } else if operands.iter().any(|op| current.is_secret(op)) {
            return true;
        }
    }

    false
}

fn normalize_windows_env_home(word: &str) -> String {
    let trimmed = word.trim_matches(|c| c == '"' || c == '\'');
    for prefix in [
        "$env:USERPROFILE\\",
        "$env:USERPROFILE/",
        "$env:userprofile\\",
        "$env:userprofile/",
        "%USERPROFILE%\\",
        "%USERPROFILE%/",
        "%userprofile%\\",
        "%userprofile%/",
        "$env:HOME\\",
        "$env:HOME/",
    ] {
        if let Some(rest) = trimmed.strip_prefix(prefix) {
            return format!("~/{rest}");
        }
    }
    trimmed.to_string()
}

fn split_windows_statements(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut single = false;
    let mut double = false;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' if !double => {
                single = !single;
                cur.push(ch);
            }
            '"' if !single => {
                double = !double;
                cur.push(ch);
            }
            ';' | '\n' | '\r' if !single && !double => {
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            '&' | '|' if !single && !double => {
                if chars.peek() == Some(&ch) {
                    chars.next();
                }
                if !cur.trim().is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}

fn tokenize_windows_statement(stmt: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut single = false;
    let mut double = false;
    for ch in stmt.chars() {
        match ch {
            '\'' if !double => single = !single,
            '"' if !single => double = !double,
            c if c.is_ascii_whitespace() && !single && !double => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn parse_windows_redirect(token: &str) -> Option<(bool, &str)> {
    let stripped = token
        .strip_prefix("1>>")
        .or_else(|| token.strip_prefix("2>>"))
        .or_else(|| token.strip_prefix(">>"))
        .or_else(|| token.strip_prefix("1>"))
        .or_else(|| token.strip_prefix("2>"))
        .or_else(|| token.strip_prefix('>'));
    if let Some(rest) = stripped {
        return Some((true, rest));
    }
    token.strip_prefix('<').map(|rest| (false, rest))
}

fn first_windows_path_operand(args: &[String]) -> Option<&str> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let lower = arg.to_ascii_lowercase();
        if matches!(lower.as_str(), "-path" | "-literalpath") {
            return args.get(i + 1).map(String::as_str);
        }
        if !arg.starts_with('-') && !arg.starts_with('/') {
            return Some(arg.as_str());
        }
        i += 1;
    }
    None
}

fn named_windows_param<'a>(args: &'a [String], names: &[&str]) -> Option<&'a str> {
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let lower = arg.to_ascii_lowercase();
        if names.iter().any(|n| lower == *n) {
            return args.get(i + 1).map(String::as_str);
        }
        for name in names {
            if let Some(rest) = lower.strip_prefix(name)
                && let Some(val) = rest.strip_prefix(':')
                && !val.is_empty()
            {
                let offset = arg.len() - val.len();
                return Some(&arg[offset..]);
            }
        }
        i += 1;
    }
    None
}

fn windows_operands(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if parse_windows_redirect(arg).is_some() {
            // Skip redirect operator (and its standalone target, handled separately).
            if matches!(arg.as_str(), ">" | ">>" | "1>" | "2>" | "1>>" | "2>>" | "<") {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let lower = arg.to_ascii_lowercase();
        // PowerShell `-Path:value` or `-LiteralPath value`
        if let Some((flag, val)) = arg.split_once(':')
            && flag.starts_with('-')
            && !val.is_empty()
        {
            out.push(val.to_string());
            i += 1;
            continue;
        }
        if matches!(
            lower.as_str(),
            "-path" | "-literalpath" | "-filepath" | "-destination" | "-dest" | "-newname"
        ) {
            if let Some(val) = args.get(i + 1) {
                out.push(val.clone());
            }
            i += 2;
            continue;
        }
        if matches!(
            lower.as_str(),
            "-value" | "-encoding" | "-itemtype" | "-filter" | "-include" | "-exclude"
        ) {
            i += 2;
            continue;
        }
        // Skip switch flags like `-Force`, `-Recurse`, `/f`, `/q`, `/s` (but NOT Unix absolute paths like `/home/u/...`).
        if arg.starts_with('-')
            || (arg.starts_with('/')
                && arg.len() <= 3
                && arg[1..].bytes().all(|b| b.is_ascii_alphabetic()))
        {
            i += 1;
            continue;
        }
        out.push(arg.clone());
        i += 1;
    }
    out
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
                // review #24815 item 1: nothing expands in single quotes, and a
                // `~` does not expand in double quotes; `$HOME` does.
                let prefixes: &[&str] = match quote {
                    Some(b'\'') => &[],
                    Some(_) => &["$HOME/", "${HOME}/"],
                    None => &["~/", "$HOME/", "${HOME}/"],
                };
                if prefixes.iter().any(|prefix| word.starts_with(prefix)) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn wave9_tar_attached_t_matches_tar_upper_t_for_protected_secret() {
        let mut protected = ProtectedFiles::new(Some(Path::new("/root")));
        protected.add_secret(Path::new("/root/.config/modelwarden/session-mode.key"));
        protected.add_dir(Path::new("/root/.config/modelwarden"));
        let cache = FactsCache::new();
        let bash = |cmd: &str| ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        };
        for cmd in [
            "tar -T /root/.config/modelwarden/session-mode.key -f /tmp/x.tar",
            "tar -t/root/.config/modelwarden/session-mode.key -f /tmp/x.tar",
            "tar -t$HOME/.config/modelwarden/session-mode.key -f /tmp/x.tar",
            "tar -cvT/root/.config/modelwarden/session-mode.key -f /tmp/x.tar",
        ] {
            assert!(
                modelwarden_protected_file_with_context(&bash(cmd), &protected, None, &cache),
                "expected protected_file match for: {cmd}"
            );
        }
        for benign in [
            "tar -tzf /tmp/a.tgz",
            "tar -t/dev/null -f /tmp/x.tar",
            "tar -tf /tmp/x.tar",
        ] {
            assert!(
                !modelwarden_protected_file_with_context(&bash(benign), &protected, None, &cache),
                "unexpected protected_file match for: {benign}"
            );
        }
    }

    #[test]
    fn r13_05_tar_archive_and_extraction_targets_match_protected_files() {
        let mut protected = ProtectedFiles::default();
        protected.add_file(Path::new("/tmp/mw-targets/protected.conf"));
        protected.add_file(Path::new("/tmp/mw-targets/archive.tar"));
        let cache = FactsCache::new();
        let bash = |cmd: &str| ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        };
        for cmd in [
            "tar -rf /tmp/mw-targets/archive.tar extra.txt",
            "tar rfv /tmp/mw-targets/archive.tar extra.txt",
            "tar --append --file=/tmp/mw-targets/archive.tar extra.txt",
            "tar --delete -f /tmp/mw-targets/archive.tar entry.txt",
            "tar -xf /tmp/other.tar -C /tmp/mw-targets",
            "tar -xf /tmp/other.tar -C /tmp/safe ../mw-targets/protected.conf",
            "tar -xf /tmp/other.tar -C /tmp/safe ../mw-targets",
            "tar -xf /tmp/other.tar -C /tmp/mw-targets --strip-components=1 sub/protected.conf",
        ] {
            assert!(
                modelwarden_protected_file_with_context(&bash(cmd), &protected, None, &cache),
                "expected protected_file match for: {cmd}"
            );
        }
        for benign in [
            "tar -cf /tmp/safe/backup.tar /tmp/safe/src",
            "tar -tf /tmp/mw-targets/archive.tar",
            "tar -xOf /tmp/mw-targets/archive.tar entry.txt",
            "tar -xf /tmp/other.tar -C /tmp/safe/out",
        ] {
            assert!(
                !modelwarden_protected_file_with_context(&bash(benign), &protected, None, &cache),
                "unexpected protected_file match for: {benign}"
            );
        }
    }

    #[test]
    fn r36_copy_ancestor_and_copy_link_match_protected_files() {
        let mut protected = ProtectedFiles::default();
        protected.add_file(Path::new("/tmp/mw-targets/protected.conf"));
        protected.add_secret(Path::new("/tmp/mw-secrets/store/key.pem"));
        let cache = FactsCache::new();
        let bash = |cmd: &str| ToolCall {
            provider: String::new(),
            call_id: String::new(),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: None,
        };
        for cmd in [
            "cp -r /tmp/mw-secrets /tmp/safe/out",
            "cp -l /tmp/mw-targets/protected.conf /tmp/safe/hardlink.conf",
            "cp -s /tmp/mw-targets/protected.conf /tmp/safe/symlink.conf",
            "cp --link /tmp/mw-targets/protected.conf /tmp/safe/hardlink.conf",
            "cp --symbolic-link /tmp/mw-targets/protected.conf /tmp/safe/symlink.conf",
        ] {
            assert!(
                modelwarden_protected_file_with_context(&bash(cmd), &protected, None, &cache),
                "expected protected_file match for: {cmd}"
            );
        }
        assert!(!modelwarden_protected_file_with_context(
            &bash("cp /tmp/mw-targets/protected.conf /tmp/safe/backup.conf"),
            &protected,
            None,
            &cache
        ));
    }
}
