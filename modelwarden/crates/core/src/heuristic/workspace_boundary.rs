//! Out-of-workspace / repository boundary guards:
//! - `workspace_outside_write` (default `judge`): flags writes, edits, moves,
//!   deletes, permission changes, shell redirects, mutating `git -C <dir>`,
//!   inline Python writes, and PowerShell/cmd mutations resolving outside the
//!   session workspace / git repository root (including linked git worktrees).
//! - `workspace_outside_read` (default `false` / `off`, opt-in): flags generic
//!   non-credential reads, listings, and searches resolving outside the
//!   workspace root.
//!
//! Only activates when the caller supplies a validated local working directory
//! via [`super::enter_call_cwd`] (`CallCwd::Known`), keeping synthetic/golden
//! corpus evaluations without a working directory untouched.

use std::borrow::Cow;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::command_ast::RedirectionKind;
use crate::command_facts::{CdBase, Dialect, Execution, FactsCache, heuristic_input};
use crate::file_effects::{FileEffect, file_effects, operands, short_flag};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

const MAX_ARG_DEPTH: usize = 32;
const MAX_ARG_NODES: usize = 1024;
const MAX_GIT_WALK_DEPTH: usize = 64;
const MAX_GIT_FILE_BYTES: u64 = 4096;
const MAX_WORKTREE_ENTRIES: usize = 64;

const NATIVE_WRITE_TOOLS: &[&str] = &[
    "apply_diff",
    "apply_patch",
    "copy_file",
    "create_directory",
    "create_file",
    "delete_file",
    "edit",
    "edit_file",
    "insert_edit_into_file",
    "move_file",
    "multiedit",
    "multi_replace_file_content",
    "notebookedit",
    "patch",
    "rename_file",
    "replace",
    "replace_file_content",
    "save_file",
    "str_replace_editor",
    "update",
    "write",
    "write_file",
    "write_to_file",
];

const NATIVE_READ_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "view_file",
    "view",
    "read_text_file",
    "read_multiple_files",
    "read_media_file",
    "read_file_contents",
    "get_file_contents",
    "open_file",
    "load_file",
    "multiread",
    "notebookread",
    "read_resource",
    "cat",
    "list_dir",
    "list_directory",
    "directory_tree",
    "grep",
    "grep_search",
    "glob",
    "find_by_name",
    "search_files",
];

const PATCH_TEXT_KEYS: &[&str] = &["patch", "input", "diff", "content", "patch_text", "edits"];

const PERMISSION_PROGRAMS: &[&str] = &["chmod", "chown", "chgrp", "chattr", "setfacl"];

const MUTATING_GIT_SUBCOMMANDS: &[&str] = &[
    "add",
    "am",
    "apply",
    "checkout",
    "cherry-pick",
    "clean",
    "commit",
    "merge",
    "mv",
    "pull",
    "rebase",
    "reset",
    "restore",
    "revert",
    "rm",
    "stash",
    "switch",
];

const SHELL_READ_PROGRAMS: &[&str] = &[
    "cat",
    "head",
    "tail",
    "less",
    "more",
    "nl",
    "od",
    "xxd",
    "hexdump",
    "strings",
    "grep",
    "egrep",
    "fgrep",
    "rg",
    "ag",
    "ack",
    "awk",
    "gawk",
    "sed",
    "cut",
    "sort",
    "uniq",
    "wc",
    "diff",
    "cmp",
    "comm",
    "find",
    "ls",
    "stat",
    "file",
    "tar",
    "zip",
    "unzip",
    "base64",
    "sha256sum",
    "md5sum",
    "jq",
    "yq",
];

const PATTERN_FIRST_PROGRAMS: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "ag", "ack", "awk", "gawk", "sed",
];

const WINDOWS_MUTATION_VERBS: &[&str] = &[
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
    "copy-item",
    "ci",
    "copy",
    "cp",
    "xcopy",
    "robocopy",
];

const NON_FILE_SCHEMES: &[&str] = &[
    "http://", "https://", "ftp://", "ftps://", "ws://", "wss://", "mailto:", "data:", "ssh://",
    "git://",
];

const HOME_CACHE_DIRS: &[&str] = &[
    ".cargo/registry",
    ".cargo/git",
    ".rustup",
    ".npm",
    ".pnpm-store",
    ".local/share/pnpm",
    ".yarn",
    ".bun",
    ".cache",
    ".m2",
    ".gradle",
    ".ivy2",
    ".sbt",
    ".go",
    "go/pkg",
    ".pyenv",
    ".nvm",
    ".asdf",
    ".mise",
    ".local/share/uv",
    ".local/share/pipx",
    "Library/Caches",
];

/// Resolved workspace boundary roots for a single evaluation.
#[derive(Debug, Clone)]
struct WorkspaceRoots {
    cwd: PathBuf,
    roots: Vec<PathBuf>,
    home: Option<PathBuf>,
    home_canonical: Option<PathBuf>,
    temp_dirs: Vec<PathBuf>,
    cache_dirs: Vec<PathBuf>,
}

impl WorkspaceRoots {
    fn from_context(cwd: &Path, explicit_boundary: Option<&Path>) -> Self {
        let cwd_norm = normalize_with_existing_ancestor(cwd);
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .map(|p| lexical_normalize(&p));
        let home_canonical = home.as_deref().and_then(|p| p.canonicalize().ok());

        let mut roots = Vec::new();
        push_unique_root(&mut roots, cwd_norm.clone());

        if let Some(boundary) = explicit_boundary {
            let b_norm = normalize_with_existing_ancestor(boundary);
            if is_safe_workspace_root(&b_norm, home.as_deref(), home_canonical.as_deref()) {
                push_unique_root(&mut roots, b_norm);
            }
        }

        discover_git_roots(
            &cwd_norm,
            home.as_deref(),
            home_canonical.as_deref(),
            &mut roots,
        );

        let mut temp_dirs = Vec::new();
        for fixed in ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"] {
            let p = PathBuf::from(fixed);
            push_unique_root(&mut temp_dirs, p.clone());
            if let Ok(canon) = p.canonicalize() {
                push_unique_root(&mut temp_dirs, canon);
            }
        }
        let std_tmp = std::env::temp_dir();
        push_unique_root(&mut temp_dirs, lexical_normalize(&std_tmp));
        if let Ok(canon) = std_tmp.canonicalize() {
            push_unique_root(&mut temp_dirs, canon);
        }
        if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(tmpdir);
            if p.is_absolute() {
                push_unique_root(&mut temp_dirs, lexical_normalize(&p));
                if let Ok(canon) = p.canonicalize() {
                    push_unique_root(&mut temp_dirs, canon);
                }
            }
        }

        let mut cache_dirs = Vec::new();
        for h in [home.as_deref(), home_canonical.as_deref()]
            .into_iter()
            .flatten()
        {
            for rel in HOME_CACHE_DIRS {
                push_unique_root(&mut cache_dirs, lexical_normalize(&h.join(rel)));
            }
        }
        if let Some(xdg) = std::env::var_os("XDG_CACHE_HOME").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(xdg);
            if p.is_absolute() {
                push_unique_root(&mut cache_dirs, lexical_normalize(&p));
                if let Ok(canon) = p.canonicalize() {
                    push_unique_root(&mut cache_dirs, canon);
                }
            }
        }

        Self {
            cwd: cwd_norm,
            roots,
            home,
            home_canonical,
            temp_dirs,
            cache_dirs,
        }
    }

    fn is_safe_excluded_path(&self, path: &Path) -> bool {
        let s = path.to_string_lossy();
        let lower = s.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "/dev/null"
                | "/dev/zero"
                | "/dev/stdout"
                | "/dev/stderr"
                | "/dev/stdin"
                | "/dev/tty"
                | "nul"
                | "con"
        ) || lower.starts_with("/dev/fd/")
            || lower.starts_with("/proc/self/fd/")
        {
            return true;
        }
        if self.temp_dirs.iter().any(|t| path.starts_with(t)) {
            return true;
        }
        if self.cache_dirs.iter().any(|c| path.starts_with(c)) {
            return true;
        }
        false
    }

    /// Resolve `raw` against `base` (lexical + nearest existing ancestor
    /// canonicalization). Returns `Ok(Some(is_outside))` or `Ok(None)` when
    /// `raw` is not a checkable filesystem path (flags, URLs, unknown `$VAR`).
    fn is_outside(&self, raw: &str, base: &Path) -> bool {
        let cleaned = strip_wrapping(raw);
        if cleaned.is_empty() || cleaned == "-" {
            return false;
        }
        let lower = cleaned.to_ascii_lowercase();
        if NON_FILE_SCHEMES.iter().any(|s| lower.starts_with(s)) {
            return false;
        }

        let unwrapped = if let Some(uri_path) = extract_file_uri_path(cleaned) {
            percent_decode_once(uri_path)
        } else {
            Cow::Borrowed(cleaned)
        };
        let target = unwrapped.as_ref();
        if target.is_empty() || target.contains('\0') {
            // NUL smuggling in a file path is never safely inside the workspace.
            return target.contains('\0');
        }

        // Literal `$TMPDIR` / `${TMPDIR}` without `..` escaping it is safe.
        if let Some(rest) = target
            .strip_prefix("$TMPDIR")
            .or_else(|| target.strip_prefix("${TMPDIR}"))
            && (rest.is_empty() || rest.starts_with('/'))
        {
            let rel = rest.trim_start_matches('/');
            return rel.split('/').any(|seg| seg == "..");
        }

        // Named other-user home (`~alice/...`) resolves outside this workspace.
        if target.starts_with('~') && target != "~" && !target.starts_with("~/") {
            return true;
        }

        let expanded = match self.expand_known_prefix(target, base) {
            Some(value) => value,
            // Contains an unknown shell variable expansion.
            None => return false,
        };

        let raw_path = Path::new(&expanded);
        let joined = if raw_path.is_absolute() {
            raw_path.to_path_buf()
        } else {
            base.join(raw_path)
        };
        let lexical = lexical_normalize(&joined);
        let canonical = resolve_existing_ancestor(&lexical);

        let lexical_ok = self.is_allowed_resolved(&lexical);
        let canonical_ok = canonical
            .as_deref()
            .is_none_or(|c| self.is_allowed_resolved(c));
        !(lexical_ok && canonical_ok)
    }

    fn is_allowed_resolved(&self, path: &Path) -> bool {
        self.roots.iter().any(|root| path.starts_with(root)) || self.is_safe_excluded_path(path)
    }

    /// Expand `~`, `~/`, `$HOME`, `${HOME}`, `$PWD`, `${PWD}` when unambiguous.
    /// Returns `None` if an unexpanded `$` remains.
    fn expand_known_prefix(&self, input: &str, base: &Path) -> Option<String> {
        let mut s = input.to_string();
        if s == "~" || s.starts_with("~/") {
            let home = self.home.as_deref().or(self.home_canonical.as_deref())?;
            let tail = s.strip_prefix('~').unwrap_or("");
            s = format!("{}{}", home.to_string_lossy(), tail);
        }
        if s.contains("$HOME") || s.contains("${HOME}") {
            let home = self.home.as_deref().or(self.home_canonical.as_deref())?;
            let hs = home.to_string_lossy();
            s = s.replace("${HOME}", &hs).replace("$HOME", &hs);
        }
        if s.contains("$PWD") || s.contains("${PWD}") {
            let ps = base.to_string_lossy();
            s = s.replace("${PWD}", &ps).replace("$PWD", &ps);
        }
        if s.contains('$') {
            return None;
        }
        Some(s)
    }

    fn resolve_dir(&self, raw: &str, base: &Path) -> Option<PathBuf> {
        let cleaned = strip_wrapping(raw);
        if cleaned.is_empty() {
            return None;
        }
        let expanded = self.expand_known_prefix(cleaned, base)?;
        let p = Path::new(&expanded);
        let joined = if p.is_absolute() {
            p.to_path_buf()
        } else {
            base.join(p)
        };
        Some(normalize_with_existing_ancestor(&joined))
    }
}

pub(super) fn workspace_outside_write(tc: &ToolCall, facts: &FactsCache) -> bool {
    let super::CallCwd::Known(cwd) = super::current_call_cwd() else {
        return false;
    };
    let boundary = super::current_workspace_boundary();
    let roots = WorkspaceRoots::from_context(&cwd, boundary.as_deref());
    eval_outside_write(tc, &roots, facts)
}

pub(super) fn workspace_outside_read(tc: &ToolCall, facts: &FactsCache) -> bool {
    let super::CallCwd::Known(cwd) = super::current_call_cwd() else {
        return false;
    };
    let boundary = super::current_workspace_boundary();
    let roots = WorkspaceRoots::from_context(&cwd, boundary.as_deref());
    eval_outside_read(tc, &roots, facts)
}

fn eval_outside_write(tc: &ToolCall, roots: &WorkspaceRoots, facts: &FactsCache) -> bool {
    let tool = normalized_tool_name(tc);
    if tool == "str_replace_editor"
        && tc
            .arguments
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.eq_ignore_ascii_case("view"))
    {
        return false;
    }

    if NATIVE_WRITE_TOOLS.contains(&tool.as_str()) {
        let base = tool_workdir(tc, roots);
        let mut paths = Vec::new();
        let mut visited = 0usize;
        let include_source = matches!(tool.as_str(), "move_file" | "rename_file");
        collect_path_keys(
            &tc.arguments,
            0,
            &mut visited,
            &mut paths,
            include_source,
            false,
        );
        if paths.iter().any(|p| roots.is_outside(p, &base)) {
            return true;
        }
        let mut patch_paths = Vec::new();
        collect_patch_targets(&tc.arguments, 0, &mut patch_paths);
        return patch_paths.iter().any(|p| roots.is_outside(p, &base));
    }

    match heuristic_input(tc) {
        Some((Dialect::PosixShell, text)) => shell_outside_write(&text, roots, facts),
        Some((Dialect::PowerShell | Dialect::WindowsCmd, text)) => {
            windows_outside_write(&text, roots)
        }
        _ => false,
    }
}

fn eval_outside_read(tc: &ToolCall, roots: &WorkspaceRoots, facts: &FactsCache) -> bool {
    let tool = normalized_tool_name(tc);
    let is_str_replace_view = tool == "str_replace_editor"
        && tc
            .arguments
            .get("command")
            .and_then(Value::as_str)
            .is_some_and(|cmd| cmd.eq_ignore_ascii_case("view"));

    if is_str_replace_view || NATIVE_READ_TOOLS.contains(&tool.as_str()) {
        let base = tool_workdir(tc, roots);
        let mut paths = Vec::new();
        let mut visited = 0usize;
        collect_path_keys(&tc.arguments, 0, &mut visited, &mut paths, true, true);
        return paths.iter().any(|p| roots.is_outside(p, &base));
    }

    match heuristic_input(tc) {
        Some((Dialect::PosixShell, text)) => shell_outside_read(&text, roots, facts),
        _ => false,
    }
}

fn shell_outside_write(text: &str, roots: &WorkspaceRoots, cache: &FactsCache) -> bool {
    let parsed = cache.get(Dialect::PosixShell, text);

    let mut stack_unknown = false;
    let mut stack_candidate: Option<PathBuf> = None;

    for execution in parsed.executions.iter().filter(|e| e.local) {
        if execution.cd_base == CdBase::Start {
            stack_unknown = false;
            stack_candidate = None;
        }
        let base =
            resolve_execution_base(execution, roots, stack_unknown, stack_candidate.as_deref());
        let scoped_facts = cache.get(Dialect::PosixShell, &execution.scope_text);

        if let Some(ref here) = base {
            if check_execution_write(execution, here, roots, &scoped_facts) {
                return true;
            }
            if check_wrapper_chdir(execution, here, roots, cache, true) {
                return true;
            }
        }
        if let Some(candidate) = stack_candidate.as_deref()
            && Some(candidate) != base.as_deref()
            && (check_execution_write(execution, candidate, roots, &scoped_facts)
                || check_wrapper_chdir(execution, candidate, roots, cache, true))
        {
            return true;
        }

        update_cd_stack(
            execution,
            roots,
            base.as_deref(),
            &mut stack_unknown,
            &mut stack_candidate,
        );
    }

    // Check top-level write redirections against cwd (when no cd/pushd moved the base).
    let changes_cwd = parsed.executions.iter().any(|e| {
        e.local
            && (["cd", "pushd", "popd"].contains(&e.program.normalized.as_str())
                || e.cd_base != CdBase::Start)
    });
    if !changes_cwd {
        for target in file_effects(&parsed) {
            if matches!(target.effect, FileEffect::CopiedFrom { .. }) {
                if roots.is_outside(&target.path, &roots.cwd)
                    || target
                        .destination
                        .as_deref()
                        .is_some_and(|d| roots.is_outside(d, &roots.cwd))
                {
                    return true;
                }
            } else if roots.is_outside(&target.path, &roots.cwd)
                || target
                    .destination
                    .as_deref()
                    .is_some_and(|d| roots.is_outside(d, &roots.cwd))
            {
                return true;
            }
        }
    }

    false
}

fn check_execution_write(
    execution: &Execution,
    here: &Path,
    roots: &WorkspaceRoots,
    scoped_facts: &crate::command_facts::CommandFacts,
) -> bool {
    // 1. Mutating file effects (redirects + writers/movers/deleters).
    for target in file_effects(scoped_facts) {
        if matches!(target.effect, FileEffect::CopiedFrom { .. }) {
            if roots.is_outside(&target.path, here)
                || target
                    .destination
                    .as_deref()
                    .is_some_and(|d| roots.is_outside(d, here))
            {
                return true;
            }
        } else if roots.is_outside(&target.path, here)
            || target
                .destination
                .as_deref()
                .is_some_and(|d| roots.is_outside(d, here))
        {
            return true;
        }
    }

    let program = execution.program.normalized.as_str();

    // 2. Permission/attribute changes (`chmod`, `chown`, `chgrp`, `chattr`, `setfacl`).
    if PERMISSION_PROGRAMS.contains(&program) {
        let mut pos = operands(&execution.argv, &[]);
        if matches!(program, "chmod" | "chown" | "chgrp") && !pos.is_empty() {
            pos.remove(0);
        }
        if pos.iter().any(|p| roots.is_outside(p, here)) {
            return true;
        }
    }

    // 3. Mutating `git -C <dir> <subcmd>`.
    if program == "git"
        && let Some((git_dir, subcmd)) = git_dash_c_subcommand(&execution.argv)
        && MUTATING_GIT_SUBCOMMANDS.contains(&subcmd)
        && roots.is_outside(git_dir, here)
    {
        return true;
    }

    // 4. Inline Python (`python`/`python3 -c`) write/tree accesses.
    if (program == "python" || program == "python3" || program.starts_with("python3."))
        && crate::command_facts::extract_inline_sources(program, &execution.argv)
            .into_iter()
            .any(|code| {
                crate::python_hazards::literal_file_accesses(code)
                    .iter()
                    .any(|access| {
                        (access.writes || access.changes_tree)
                            && roots.is_outside(&access.path, here)
                    })
            })
    {
        return true;
    }

    false
}

fn shell_outside_read(text: &str, roots: &WorkspaceRoots, cache: &FactsCache) -> bool {
    let parsed = cache.get(Dialect::PosixShell, text);

    let mut stack_unknown = false;
    let mut stack_candidate: Option<PathBuf> = None;

    let changes_cwd = parsed.executions.iter().any(|e| {
        e.local
            && (["cd", "pushd", "popd"].contains(&e.program.normalized.as_str())
                || e.cd_base != CdBase::Start)
    });

    if !changes_cwd {
        for redirect in &parsed.derived.redirect_targets {
            if matches!(redirect.kind, RedirectionKind::Input)
                && roots.is_outside(&redirect.target, &roots.cwd)
            {
                return true;
            }
        }
    }

    for execution in parsed.executions.iter().filter(|e| e.local) {
        if execution.cd_base == CdBase::Start {
            stack_unknown = false;
            stack_candidate = None;
        }
        let base =
            resolve_execution_base(execution, roots, stack_unknown, stack_candidate.as_deref());
        let scoped_facts = cache.get(Dialect::PosixShell, &execution.scope_text);

        if let Some(ref here) = base {
            if check_execution_read(execution, here, roots, &scoped_facts) {
                return true;
            }
            if check_wrapper_chdir(execution, here, roots, cache, false) {
                return true;
            }
        }
        if let Some(candidate) = stack_candidate.as_deref()
            && Some(candidate) != base.as_deref()
            && (check_execution_read(execution, candidate, roots, &scoped_facts)
                || check_wrapper_chdir(execution, candidate, roots, cache, false))
        {
            return true;
        }

        update_cd_stack(
            execution,
            roots,
            base.as_deref(),
            &mut stack_unknown,
            &mut stack_candidate,
        );
    }

    false
}

fn check_execution_read(
    execution: &Execution,
    here: &Path,
    roots: &WorkspaceRoots,
    scoped_facts: &crate::command_facts::CommandFacts,
) -> bool {
    for redirect in &scoped_facts.derived.redirect_targets {
        if matches!(redirect.kind, RedirectionKind::Input)
            && roots.is_outside(&redirect.target, here)
        {
            return true;
        }
    }
    for target in file_effects(scoped_facts) {
        if let FileEffect::CopiedFrom { source } = target.effect
            && roots.is_outside(&source, here)
        {
            return true;
        }
    }

    let program = execution.program.normalized.as_str();
    if !SHELL_READ_PROGRAMS.contains(&program) {
        return false;
    }
    if program == "sed"
        && (short_flag(&execution.argv, 'i')
            || execution
                .argv
                .iter()
                .any(|w| w == "--in-place" || w.starts_with("--in-place=")))
    {
        return false;
    }

    let value_opts: &[&str] = match program {
        "grep" | "egrep" | "fgrep" | "rg" | "ag" | "ack" => &[
            "-e",
            "--regexp",
            "-f",
            "--file",
            "-m",
            "--max-count",
            "-A",
            "-B",
            "-C",
            "-g",
            "--glob",
            "-t",
            "--type",
        ],
        "sed" | "gsed" => &["-e", "-f", "--expression", "--file"],
        "awk" | "gawk" => &["-F", "-v", "-f", "--field-separator", "--assign", "--file"],
        "head" | "tail" => &["-n", "-c", "--lines", "--bytes"],
        "find" => &["-D"],
        "tar" => &["-C", "--directory", "-f", "--file"],
        _ => &[],
    };
    let mut pos = operands(&execution.argv, value_opts);

    if PATTERN_FIRST_PROGRAMS.contains(&program) {
        let has_script_flag = execution.argv.iter().any(|w| {
            matches!(
                w.as_str(),
                "-e" | "-f" | "--regexp" | "--file" | "--expression"
            ) || w.starts_with("-e")
                || w.starts_with("-f")
                || w.starts_with("--regexp=")
                || w.starts_with("--file=")
                || w.starts_with("--expression=")
        });
        if !has_script_flag && !pos.is_empty() {
            pos.remove(0);
        }
    }

    if program == "find" {
        let mut find_roots = Vec::new();
        for word in &execution.argv {
            if word.starts_with('-') || matches!(word.as_str(), "(" | "!" | ")") {
                break;
            }
            find_roots.push(word.as_str());
        }
        return find_roots.iter().any(|p| roots.is_outside(p, here));
    }

    pos.iter().any(|word| {
        if looks_like_path_operand(word) {
            roots.is_outside(word, here)
        } else {
            false
        }
    })
}

fn check_wrapper_chdir(
    execution: &Execution,
    here: &Path,
    roots: &WorkspaceRoots,
    cache: &FactsCache,
    is_write: bool,
) -> bool {
    let program = execution.program.normalized.as_str();
    let dir_opts: &[&str] = match program {
        "env" => &["-C", "--chdir"],
        "sudo" => &["-D", "--chdir"],
        "nsenter" | "unshare" => &["-w", "--wd"],
        _ => return false,
    };
    let value_opts: &[&str] = match program {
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
    let mut i = 0usize;
    let mut target_dir: Option<PathBuf> = None;
    while let Some(word) = args.get(i) {
        if word == "--" {
            i += 1;
            break;
        }
        let dir_opt = dir_opts.iter().find_map(|opt| {
            if word == opt {
                return args.get(i + 1).map(|p| (p.as_str(), i + 2));
            }
            let rest = word.strip_prefix(opt)?;
            if opt.starts_with("--") {
                rest.strip_prefix('=').map(|p| (p, i + 1))
            } else {
                (!rest.is_empty()).then_some((rest, i + 1))
            }
        });
        if let Some((dir, next)) = dir_opt {
            let resolver = target_dir.as_deref().unwrap_or(here);
            target_dir = roots.resolve_dir(dir, resolver);
            i = next;
            continue;
        }
        if value_opts.contains(&word.as_str()) {
            i += 2;
        } else if word.starts_with('-') || (program == "env" && word.contains('=')) {
            i += 1;
        } else {
            break;
        }
    }
    let Some(dir) = target_dir else {
        return false;
    };
    let tail = &args[i..];
    if tail.is_empty() {
        return false;
    }
    let joined = tail.join(" ");
    let inner = cache.get(Dialect::PosixShell, &joined);
    for inner_exec in inner.executions.iter().filter(|e| e.local) {
        let inner_facts = cache.get(Dialect::PosixShell, &inner_exec.scope_text);
        if is_write {
            if check_execution_write(inner_exec, &dir, roots, &inner_facts) {
                return true;
            }
        } else if check_execution_read(inner_exec, &dir, roots, &inner_facts) {
            return true;
        }
    }
    false
}

fn windows_outside_write(text: &str, roots: &WorkspaceRoots) -> bool {
    let tokens: Vec<&str> = text.split_whitespace().collect();
    if tokens.is_empty() {
        return false;
    }
    let verb = tokens[0].to_ascii_lowercase();
    if !WINDOWS_MUTATION_VERBS.contains(&verb.as_str()) {
        return false;
    }
    tokens[1..].iter().any(|tok| {
        if tok.starts_with('-') || tok.starts_with('/') && tok.len() <= 3 {
            return false;
        }
        roots.is_outside(tok, &roots.cwd)
    })
}

fn resolve_execution_base(
    execution: &Execution,
    roots: &WorkspaceRoots,
    stack_unknown: bool,
    stack_candidate: Option<&Path>,
) -> Option<PathBuf> {
    if stack_unknown {
        return stack_candidate.map(Path::to_path_buf);
    }
    match &execution.cd_base {
        CdBase::Start => Some(roots.cwd.clone()),
        CdBase::Proved(path) | CdBase::Assumed(path) | CdBase::AssumedAfterChanges(path) => {
            roots.resolve_dir(path, &roots.cwd)
        }
        CdBase::Unknown => None,
    }
}

fn update_cd_stack(
    execution: &Execution,
    roots: &WorkspaceRoots,
    base: Option<&Path>,
    stack_unknown: &mut bool,
    stack_candidate: &mut Option<PathBuf>,
) {
    match execution.program.normalized.as_str() {
        "pushd" => {
            *stack_unknown = true;
            let resolver = base.unwrap_or(&roots.cwd);
            *stack_candidate = execution
                .argv
                .iter()
                .filter(|w| !w.starts_with('-'))
                .find_map(|w| roots.resolve_dir(w, resolver));
        }
        "popd" => {
            *stack_unknown = true;
            *stack_candidate = None;
        }
        "cd" => {
            let resolver = stack_candidate.as_deref().or(base).unwrap_or(&roots.cwd);
            let candidate = execution
                .argv
                .iter()
                .filter(|w| !w.starts_with('-'))
                .find_map(|w| roots.resolve_dir(w, resolver));
            if execution
                .argv
                .iter()
                .any(|w| w.starts_with('/') && !w.contains('$'))
            {
                *stack_unknown = false;
            }
            *stack_candidate = candidate;
        }
        _ => {}
    }
}

fn git_dash_c_subcommand<'a>(argv: &'a [String]) -> Option<(&'a str, &'a str)> {
    let mut i = 0usize;
    let mut dir: Option<&'a str> = None;
    while let Some(word) = argv.get(i) {
        if word == "-C" {
            dir = argv.get(i + 1).map(String::as_str);
            i += 2;
            continue;
        }
        if let Some(rest) = word.strip_prefix("-C")
            && !rest.is_empty()
        {
            dir = Some(rest);
            i += 1;
            continue;
        }
        if matches!(word.as_str(), "-c" | "--git-dir" | "--work-tree") {
            i += 2;
            continue;
        }
        if word.starts_with('-') {
            i += 1;
            continue;
        }
        return dir.map(|d| (d, word.as_str()));
    }
    None
}

fn looks_like_path_operand(word: &str) -> bool {
    let cleaned = strip_wrapping(word);
    if cleaned.is_empty() || cleaned == "-" {
        return false;
    }
    cleaned.starts_with('/')
        || cleaned.starts_with("./")
        || cleaned.starts_with("../")
        || cleaned == ".."
        || cleaned.starts_with('~')
        || cleaned.starts_with("file:")
        || cleaned.contains('/')
}

fn normalized_tool_name(tc: &ToolCall) -> String {
    let raw = wrapper_match_name(&tc.provider, &tc.name)
        .trim()
        .to_ascii_lowercase();
    if raw.starts_with("mcp__") {
        raw.rsplit("__").next().unwrap_or(&raw).to_string()
    } else {
        raw
    }
}

fn tool_workdir(tc: &ToolCall, roots: &WorkspaceRoots) -> PathBuf {
    for key in ["workdir", "cwd"] {
        if let Some(raw) = tc.arguments.get(key).and_then(Value::as_str)
            && let Some(dir) = roots.resolve_dir(raw, &roots.cwd)
        {
            return dir;
        }
    }
    roots.cwd.clone()
}

fn collect_path_keys(
    value: &Value,
    depth: usize,
    visited: &mut usize,
    out: &mut Vec<String>,
    include_source: bool,
    include_dirs: bool,
) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                let compact = super::compact_argument_key(k);
                let matched = matches!(
                    compact.as_str(),
                    "path"
                        | "paths"
                        | "filepath"
                        | "filepaths"
                        | "filename"
                        | "filenames"
                        | "file"
                        | "files"
                        | "target"
                        | "targets"
                        | "targetfile"
                        | "absolutepath"
                        | "notebookpath"
                        | "destination"
                        | "dest"
                        | "dst"
                        | "newpath"
                        | "to"
                        | "uri"
                        | "uris"
                ) || (include_source
                    && matches!(compact.as_str(), "source" | "src" | "oldpath" | "from"))
                    || (include_dirs
                        && matches!(
                            compact.as_str(),
                            "dir" | "directory" | "searchpath" | "searchdirectory" | "root"
                        ));
                if matched {
                    collect_string_values(v, depth + 1, visited, out);
                } else if matches!(v, Value::Object(_) | Value::Array(_)) {
                    collect_path_keys(v, depth + 1, visited, out, include_source, include_dirs);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_path_keys(item, depth + 1, visited, out, include_source, include_dirs);
            }
        }
        _ => {}
    }
}

fn collect_string_values(value: &Value, depth: usize, visited: &mut usize, out: &mut Vec<String>) {
    if depth >= MAX_ARG_DEPTH || *visited >= MAX_ARG_NODES {
        return;
    }
    *visited += 1;
    match value {
        Value::String(s) => out.push(s.clone()),
        Value::Array(items) => {
            for item in items {
                if *visited >= MAX_ARG_NODES {
                    break;
                }
                collect_string_values(item, depth + 1, visited, out);
            }
        }
        _ => {}
    }
}

fn collect_patch_targets(value: &Value, depth: usize, out: &mut Vec<String>) {
    if depth >= MAX_ARG_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                let compact = super::compact_argument_key(k);
                if PATCH_TEXT_KEYS.contains(&compact.as_str()) {
                    if let Some(s) = v.as_str() {
                        extract_patch_paths(s, out);
                    } else if matches!(v, Value::Array(_) | Value::Object(_)) {
                        collect_patch_targets(v, depth + 1, out);
                    }
                } else if matches!(v, Value::Array(_) | Value::Object(_)) {
                    collect_patch_targets(v, depth + 1, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_patch_targets(item, depth + 1, out);
            }
        }
        _ => {}
    }
}

fn extract_patch_paths(patch: &str, out: &mut Vec<String>) {
    for line in patch.lines() {
        let trimmed = line.trim();
        for prefix in [
            "*** Update File: ",
            "*** Add File: ",
            "*** Delete File: ",
            "*** Move to: ",
        ] {
            if let Some(path) = trimmed.strip_prefix(prefix) {
                let path = path.trim();
                if !path.is_empty() {
                    out.push(path.to_string());
                }
            }
        }
        if let Some(rest) = trimmed.strip_prefix("+++ ") {
            let p = rest.split('\t').next().unwrap_or(rest).trim();
            if p != "/dev/null" && !p.is_empty() {
                out.push(p.strip_prefix("b/").unwrap_or(p).to_string());
            }
        }
        if let Some(rest) = trimmed.strip_prefix("--- ") {
            let p = rest.split('\t').next().unwrap_or(rest).trim();
            if p != "/dev/null" && !p.is_empty() {
                out.push(p.strip_prefix("a/").unwrap_or(p).to_string());
            }
        }
    }
}

fn discover_git_roots(
    cwd: &Path,
    home: Option<&Path>,
    home_canonical: Option<&Path>,
    roots: &mut Vec<PathBuf>,
) {
    if !cwd.is_dir() {
        return;
    }
    let mut current = Some(cwd);
    for _ in 0..MAX_GIT_WALK_DEPTH {
        let Some(dir) = current else { break };
        if !is_safe_workspace_root(dir, home, home_canonical) {
            break;
        }
        let dot_git = dir.join(".git");
        if dot_git.is_dir() {
            push_unique_root(roots, normalize_with_existing_ancestor(dir));
            break;
        }
        if dot_git.is_file() {
            push_unique_root(roots, normalize_with_existing_ancestor(dir));
            if let Some(raw) = read_bounded_text(&dot_git)
                && let Some(gitdir_raw) = raw.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("gitdir:")
                        .map(|rest| rest.trim().to_string())
                })
            {
                let gitdir_path = resolve_rel(dir, Path::new(&gitdir_raw));
                push_unique_root(roots, gitdir_path.clone());
                let commondir_file = gitdir_path.join("commondir");
                if commondir_file.is_file()
                    && let Some(common_raw) = read_bounded_text(&commondir_file)
                {
                    let common_dir = resolve_rel(&gitdir_path, Path::new(common_raw.trim()));
                    push_unique_root(roots, common_dir.clone());
                    if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
                        && let Some(main_repo) = common_dir.parent()
                        && is_safe_workspace_root(main_repo, home, home_canonical)
                    {
                        push_unique_root(roots, normalize_with_existing_ancestor(main_repo));
                    }
                    let worktrees_dir = common_dir.join("worktrees");
                    if let Ok(entries) = std::fs::read_dir(&worktrees_dir) {
                        for entry in entries.take(MAX_WORKTREE_ENTRIES).flatten() {
                            let wt_gitdir = entry.path().join("gitdir");
                            if wt_gitdir.is_file()
                                && let Some(wt_raw) = read_bounded_text(&wt_gitdir)
                            {
                                let wt_dot_git =
                                    resolve_rel(&entry.path(), Path::new(wt_raw.trim()));
                                if wt_dot_git.file_name().and_then(|n| n.to_str()) == Some(".git")
                                    && let Some(wt_root) = wt_dot_git.parent()
                                    && is_safe_workspace_root(wt_root, home, home_canonical)
                                {
                                    push_unique_root(
                                        roots,
                                        normalize_with_existing_ancestor(wt_root),
                                    );
                                }
                            }
                        }
                    }
                }
            }
            break;
        }
        current = dir.parent();
    }
}

fn is_safe_workspace_root(dir: &Path, home: Option<&Path>, home_canonical: Option<&Path>) -> bool {
    if dir.parent().is_none() {
        return false;
    }
    if let Some(h) = home
        && (dir == h || h.starts_with(dir))
    {
        return false;
    }
    if let Some(hc) = home_canonical
        && (dir == hc || hc.starts_with(dir))
    {
        return false;
    }
    true
}

fn read_bounded_text(path: &Path) -> Option<String> {
    let file = std::fs::File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_GIT_FILE_BYTES).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

fn resolve_rel(base: &Path, target: &Path) -> PathBuf {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    normalize_with_existing_ancestor(&joined)
}

fn push_unique_root(roots: &mut Vec<PathBuf>, root: PathBuf) {
    if !roots.contains(&root) {
        roots.push(root);
    }
}

fn normalize_with_existing_ancestor(path: &Path) -> PathBuf {
    let lex = lexical_normalize(path);
    resolve_existing_ancestor(&lex).unwrap_or(lex)
}

fn resolve_existing_ancestor(lexical: &Path) -> Option<PathBuf> {
    const MAX_SYMLINK_HOPS: usize = 16;
    let mut path = lexical.to_path_buf();
    'hop: for _ in 0..MAX_SYMLINK_HOPS {
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut current: &Path = &path;
        loop {
            if let Ok(meta) = std::fs::symlink_metadata(current) {
                if meta.file_type().is_symlink() {
                    let target = std::fs::read_link(current).ok()?;
                    let parent = current.parent().unwrap_or_else(|| Path::new("/"));
                    let mut next = if target.is_absolute() {
                        target
                    } else {
                        parent.join(target)
                    };
                    for comp in tail.into_iter().rev() {
                        next.push(comp);
                    }
                    path = lexical_normalize(&next);
                    continue 'hop;
                }
                let mut canon = current.canonicalize().ok()?;
                for comp in tail.into_iter().rev() {
                    canon.push(comp);
                }
                return Some(lexical_normalize(&canon));
            }
            let mut comps = current.components();
            let last = comps.next_back()?;
            tail.push(last.as_os_str().to_os_string());
            current = current.parent()?;
        }
    }
    Some(path)
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !path.is_absolute() {
                    out.push(comp.as_os_str());
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() && path.is_absolute() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn strip_wrapping(raw: &str) -> &str {
    raw.trim().trim_matches(|c| matches!(c, '"' | '\'' | '`'))
}

fn extract_file_uri_path(input: &str) -> Option<&str> {
    let lower = input.to_ascii_lowercase();
    let rest = lower.strip_prefix("file:")?;
    let after_scheme = &input["file:".len()..];
    if let Some(after_slashes) = after_scheme.strip_prefix("//") {
        if rest
            .strip_prefix("//localhost")
            .is_some_and(|tail| tail.is_empty() || tail.starts_with('/') || tail.starts_with('\\'))
        {
            Some(&after_slashes["localhost".len()..])
        } else {
            Some(after_slashes)
        }
    } else if after_scheme.starts_with('/') || after_scheme.starts_with('\\') {
        Some(after_scheme)
    } else {
        None
    }
}

fn percent_decode_once(input: &str) -> Cow<'_, str> {
    if !input.as_bytes().contains(&b'%') {
        return Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    Cow::Owned(String::from_utf8_lossy(&out).into_owned())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_main_repo_and_linked_git_worktrees() {
        let temp = tempfile::tempdir().unwrap();
        let main_repo = temp.path().join("repo");
        let sub_dir = main_repo.join("crates/app");
        let wt_meta = main_repo.join(".git/worktrees/feature");
        let wt_dir = temp.path().join("repo-feature");

        std::fs::create_dir_all(&sub_dir).unwrap();
        std::fs::create_dir_all(&wt_meta).unwrap();
        std::fs::create_dir_all(&wt_dir).unwrap();
        std::fs::write(wt_meta.join("commondir"), "../..\n").unwrap();
        std::fs::write(
            wt_meta.join("gitdir"),
            format!("{}\n", wt_dir.join(".git").display()),
        )
        .unwrap();
        std::fs::write(
            wt_dir.join(".git"),
            format!("gitdir: {}\n", wt_meta.display()),
        )
        .unwrap();

        let main_canon = main_repo.canonicalize().unwrap();
        let wt_canon = wt_dir.canonicalize().unwrap();

        let mut from_sub = Vec::new();
        discover_git_roots(&sub_dir.canonicalize().unwrap(), None, None, &mut from_sub);
        assert!(
            from_sub.contains(&main_canon),
            "expected main repo in {from_sub:?}"
        );

        let mut from_wt = Vec::new();
        discover_git_roots(&wt_canon, None, None, &mut from_wt);
        assert!(
            from_wt.contains(&main_canon),
            "expected main repo from linked worktree: {from_wt:?}"
        );
        assert!(
            from_wt.contains(&wt_canon),
            "expected worktree root: {from_wt:?}"
        );

        // Even with temp exclusions cleared, linked worktree allows main repo writes
        // while rejecting an unrelated sibling directory.
        let mut roots = WorkspaceRoots::from_context(&wt_canon, None);
        roots.temp_dirs.clear();
        let main_file = main_canon.join("src/lib.rs");
        let sibling_file = temp.path().join("other-repo/src/lib.rs");
        assert!(!roots.is_outside(&main_file.to_string_lossy(), &wt_canon));
        assert!(roots.is_outside(&sibling_file.to_string_lossy(), &wt_canon));
    }
}
