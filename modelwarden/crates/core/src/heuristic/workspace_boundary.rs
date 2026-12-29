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

use std::io::Read;
use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::command_ast::RedirectionKind;
use crate::command_facts::{CdBase, Dialect, Execution, FactsCache, heuristic_input};
use crate::file_effects::{FileEffect, file_effects, operands, short_flag};
use crate::path_spelling::strip_file_uri_and_decode;
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

const MAX_ARG_DEPTH: usize = 32;
const MAX_ARG_NODES: usize = 1024;
const MAX_GIT_WALK_DEPTH: usize = 64;
const MAX_GIT_FILE_BYTES: u64 = 4096;
const MAX_WORKTREE_ENTRIES: usize = 64;
const MAX_DIR_STACK: usize = 32;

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

        if let Some(boundary) = explicit_boundary
            && let Some(b_norm) = normalize_checked(boundary)
            && is_safe_workspace_root(&b_norm, home.as_deref(), home_canonical.as_deref())
        {
            push_unique_root(&mut roots, b_norm);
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
        push_safe_env_dir(
            &mut temp_dirs,
            &std::env::temp_dir(),
            home.as_deref(),
            home_canonical.as_deref(),
        );
        if let Some(tmpdir) = std::env::var_os("TMPDIR").filter(|v| !v.is_empty()) {
            let p = PathBuf::from(tmpdir);
            if p.is_absolute() {
                push_safe_env_dir(
                    &mut temp_dirs,
                    &p,
                    home.as_deref(),
                    home_canonical.as_deref(),
                );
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
                push_safe_env_dir(
                    &mut cache_dirs,
                    &p,
                    home.as_deref(),
                    home_canonical.as_deref(),
                );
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

        let unwrapped = strip_file_uri_and_decode(cleaned);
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
        let lexical_ok = self.is_allowed_resolved(&lexical);
        let canonical_ok = match resolve_existing_ancestor(&lexical) {
            ResolvedAncestor::Resolved(c) => self.is_allowed_resolved(&c),
            ResolvedAncestor::NotFound => true,
            ResolvedAncestor::Unresolved => false,
        };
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
    let mut dir_stack: Vec<PathBuf> = vec![roots.cwd.clone()];

    for execution in parsed.executions.iter().filter(|e| e.local) {
        if execution.cd_base == CdBase::Start {
            stack_unknown = false;
            dir_stack.clear();
            dir_stack.push(roots.cwd.clone());
        }
        let base = resolve_execution_base(execution, roots, stack_unknown, &dir_stack);
        let scoped_facts = cache.get(Dialect::PosixShell, &execution.scope_text);

        if let Some(ref here) = base {
            if check_execution_write(execution, here, roots, &scoped_facts, false) {
                return true;
            }
            if check_wrapper_chdir(execution, here, roots, cache, true, false) {
                return true;
            }
        } else {
            // Even when cwd is unknown (`cd "$UNSET"`, stack underflow, etc.),
            // still check literal absolute/`~`/`$HOME` targets against `roots.cwd`.
            if check_execution_write(execution, &roots.cwd, roots, &scoped_facts, true) {
                return true;
            }
            if check_wrapper_chdir(execution, &roots.cwd, roots, cache, true, true) {
                return true;
            }
        }
        if !stack_unknown
            && let Some(candidate) = dir_stack.last().map(PathBuf::as_path)
            && Some(candidate) != base.as_deref()
            && (check_execution_write(execution, candidate, roots, &scoped_facts, false)
                || check_wrapper_chdir(execution, candidate, roots, cache, true, false))
        {
            return true;
        }

        update_cd_stack(
            execution,
            roots,
            base.as_deref(),
            &mut stack_unknown,
            &mut dir_stack,
        );
    }

    // Check top-level write redirections against cwd; when a command changes cwd,
    // still check literal absolute/`~`/`$HOME` targets against `roots.cwd`.
    let changes_cwd = parsed.executions.iter().any(|e| {
        e.local
            && (["cd", "pushd", "popd"].contains(&e.program.normalized.as_str())
                || e.cd_base != CdBase::Start)
    });
    for target in file_effects(&parsed) {
        let is_out = |p: &str| {
            (!changes_cwd || is_cwd_independent_target(p)) && roots.is_outside(p, &roots.cwd)
        };
        if is_out(&target.path) || target.destination.as_deref().is_some_and(is_out) {
            return true;
        }
    }
    if has_outside_raw_write_redirect(&parsed, &roots.cwd, roots, changes_cwd) {
        return true;
    }

    false
}

fn has_outside_raw_write_redirect(
    facts: &crate::command_facts::CommandFacts,
    here: &Path,
    roots: &WorkspaceRoots,
    absolute_only: bool,
) -> bool {
    facts.derived.write_redirects.iter().any(|wr| {
        if wr.literal {
            return false;
        }
        let target = wr.target_value.as_str();
        let is_unquoted_tilde = wr.raw_target == "~" || wr.raw_target.starts_with("~/");
        let is_home_or_abs = target == "$HOME"
            || target.starts_with("$HOME/")
            || target == "${HOME}"
            || target.starts_with("${HOME}/")
            || target.starts_with('/');
        if !(is_unquoted_tilde || is_home_or_abs) {
            return false;
        }
        (!absolute_only || is_cwd_independent_target(target)) && roots.is_outside(target, here)
    })
}

fn check_execution_write(
    execution: &Execution,
    here: &Path,
    roots: &WorkspaceRoots,
    scoped_facts: &crate::command_facts::CommandFacts,
    absolute_only: bool,
) -> bool {
    let is_out =
        |p: &str| (!absolute_only || is_cwd_independent_target(p)) && roots.is_outside(p, here);

    // 1. Mutating file effects (redirects + writers/movers/deleters).
    for target in file_effects(scoped_facts) {
        if is_out(&target.path) || target.destination.as_deref().is_some_and(is_out) {
            return true;
        }
    }
    if has_outside_raw_write_redirect(scoped_facts, here, roots, absolute_only) {
        return true;
    }

    let program = execution.program.normalized.as_str();

    // 2. Permission/attribute changes (`chmod`, `chown`, `chgrp`, `chattr`, `setfacl`).
    if PERMISSION_PROGRAMS.contains(&program) {
        let mut pos = operands(&execution.argv, &[]);
        if matches!(program, "chmod" | "chown" | "chgrp") && !pos.is_empty() {
            pos.remove(0);
        }
        if pos.iter().any(|p| is_out(p)) {
            return true;
        }
    }

    // 3. Mutating `git -C <dir> <subcmd>`.
    if program == "git"
        && let Some((git_dir, subcmd)) = git_dash_c_subcommand(&execution.argv)
        && MUTATING_GIT_SUBCOMMANDS.contains(&subcmd)
        && is_out(git_dir)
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
                    .any(|access| (access.writes || access.changes_tree) && is_out(&access.path))
            })
    {
        return true;
    }

    false
}

fn shell_outside_read(text: &str, roots: &WorkspaceRoots, cache: &FactsCache) -> bool {
    let parsed = cache.get(Dialect::PosixShell, text);

    let mut stack_unknown = false;
    let mut dir_stack: Vec<PathBuf> = vec![roots.cwd.clone()];

    let changes_cwd = parsed.executions.iter().any(|e| {
        e.local
            && (["cd", "pushd", "popd"].contains(&e.program.normalized.as_str())
                || e.cd_base != CdBase::Start)
    });

    for redirect in &parsed.derived.redirect_targets {
        if matches!(redirect.kind, RedirectionKind::Input)
            && (!changes_cwd || is_cwd_independent_target(&redirect.target))
            && roots.is_outside(&redirect.target, &roots.cwd)
        {
            return true;
        }
    }

    for execution in parsed.executions.iter().filter(|e| e.local) {
        if execution.cd_base == CdBase::Start {
            stack_unknown = false;
            dir_stack.clear();
            dir_stack.push(roots.cwd.clone());
        }
        let base = resolve_execution_base(execution, roots, stack_unknown, &dir_stack);
        let scoped_facts = cache.get(Dialect::PosixShell, &execution.scope_text);

        if let Some(ref here) = base {
            if check_execution_read(execution, here, roots, &scoped_facts, false) {
                return true;
            }
            if check_wrapper_chdir(execution, here, roots, cache, false, false) {
                return true;
            }
        } else {
            if check_execution_read(execution, &roots.cwd, roots, &scoped_facts, true) {
                return true;
            }
            if check_wrapper_chdir(execution, &roots.cwd, roots, cache, false, true) {
                return true;
            }
        }
        if !stack_unknown
            && let Some(candidate) = dir_stack.last().map(PathBuf::as_path)
            && Some(candidate) != base.as_deref()
            && (check_execution_read(execution, candidate, roots, &scoped_facts, false)
                || check_wrapper_chdir(execution, candidate, roots, cache, false, false))
        {
            return true;
        }

        update_cd_stack(
            execution,
            roots,
            base.as_deref(),
            &mut stack_unknown,
            &mut dir_stack,
        );
    }

    false
}

fn check_execution_read(
    execution: &Execution,
    here: &Path,
    roots: &WorkspaceRoots,
    scoped_facts: &crate::command_facts::CommandFacts,
    absolute_only: bool,
) -> bool {
    let is_out =
        |p: &str| (!absolute_only || is_cwd_independent_target(p)) && roots.is_outside(p, here);

    for redirect in &scoped_facts.derived.redirect_targets {
        if matches!(redirect.kind, RedirectionKind::Input) && is_out(&redirect.target) {
            return true;
        }
    }
    for target in file_effects(scoped_facts) {
        if let FileEffect::CopiedFrom { source } = target.effect
            && is_out(&source)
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
        return find_roots.iter().any(|p| is_out(p));
    }

    pos.iter().any(|word| {
        if looks_like_path_operand(word) {
            is_out(word)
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
    absolute_only: bool,
) -> bool {
    let program = execution.program.normalized.as_str();
    let dir_opts: &[&str] = match program {
        "env" => &["-C", "--chdir"],
        "sudo" => &["-D", "--chdir"],
        "nsenter" | "unshare" => &["-w", "--wd"],
        "systemd-run" => &["--working-directory"],
        "proot" => &["-w", "--cwd", "--pwd"],
        "bwrap" => &["--chdir"],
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
        "systemd-run" => &[
            "-u",
            "--unit",
            "-p",
            "--property",
            "-E",
            "--setenv",
            "--uid",
            "--gid",
            "--description",
            "--slice",
        ],
        "proot" => &[
            "-r",
            "--rootfs",
            "-b",
            "--bind",
            "-q",
            "--qemu",
            "-i",
            "--change-id",
        ],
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
            if absolute_only && target_dir.is_none() && !is_cwd_independent_target(dir) {
                return false;
            }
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
            if check_execution_write(inner_exec, &dir, roots, &inner_facts, false) {
                return true;
            }
        } else if check_execution_read(inner_exec, &dir, roots, &inner_facts, false) {
            return true;
        }
    }
    false
}

fn is_cwd_independent_target(raw: &str) -> bool {
    let cleaned = strip_wrapping(raw);
    let target = strip_file_uri_and_decode(cleaned);
    let t = target.as_ref();
    t.starts_with('/')
        || t == "~"
        || t.starts_with("~/")
        || (t.starts_with('~') && !t.starts_with("~/"))
        || t == "$HOME"
        || t.starts_with("$HOME/")
        || t == "${HOME}"
        || t.starts_with("${HOME}/")
        || t == "$TMPDIR"
        || t.starts_with("$TMPDIR/")
        || t == "${TMPDIR}"
        || t.starts_with("${TMPDIR}/")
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
    dir_stack: &[PathBuf],
) -> Option<PathBuf> {
    if stack_unknown {
        return None;
    }
    match &execution.cd_base {
        CdBase::Start => Some(roots.cwd.clone()),
        CdBase::Proved(path) | CdBase::Assumed(path) | CdBase::AssumedAfterChanges(path) => {
            roots.resolve_dir(path, &roots.cwd)
        }
        CdBase::Unknown => dir_stack.last().cloned(),
    }
}

fn update_cd_stack(
    execution: &Execution,
    roots: &WorkspaceRoots,
    base: Option<&Path>,
    stack_unknown: &mut bool,
    dir_stack: &mut Vec<PathBuf>,
) {
    match execution.program.normalized.as_str() {
        "pushd" => {
            let has_stack_index = execution.argv.iter().any(|w| {
                w.starts_with('+')
                    || (w.starts_with('-')
                        && w.len() > 1
                        && w[1..].bytes().all(|b| b.is_ascii_digit()))
            });
            if has_stack_index {
                *stack_unknown = true;
                return;
            }
            let Some(arg) = execution
                .argv
                .iter()
                .find(|w| !w.starts_with('-') && !w.starts_with('+'))
            else {
                let len = dir_stack.len();
                if len >= 2 {
                    dir_stack.swap(len - 1, len - 2);
                } else {
                    *stack_unknown = true;
                }
                return;
            };
            let resolver = base
                .or_else(|| dir_stack.last().map(PathBuf::as_path))
                .unwrap_or(&roots.cwd);
            if let Some(dir) = roots.resolve_dir(arg, resolver) {
                if dir_stack.len() >= MAX_DIR_STACK {
                    *stack_unknown = true;
                    dir_stack.remove(0);
                }
                dir_stack.push(dir);
            } else {
                *stack_unknown = true;
            }
        }
        "popd" => {
            let has_stack_index = execution.argv.iter().any(|w| {
                w.starts_with('+')
                    || (w.starts_with('-')
                        && w.len() > 1
                        && w[1..].bytes().all(|b| b.is_ascii_digit()))
            });
            if has_stack_index || dir_stack.len() <= 1 {
                *stack_unknown = true;
                return;
            }
            dir_stack.pop();
        }
        "cd" => {
            let resolver = base
                .or_else(|| dir_stack.last().map(PathBuf::as_path))
                .unwrap_or(&roots.cwd);
            let Some(arg) = execution
                .argv
                .iter()
                .find(|w| w.as_str() != "--" && (w.as_str() == "-" || !w.starts_with('-')))
            else {
                if let Some(home) = roots.home.as_ref().or(roots.home_canonical.as_ref()) {
                    *stack_unknown = false;
                    if let Some(top) = dir_stack.last_mut() {
                        *top = home.clone();
                    } else {
                        dir_stack.push(home.clone());
                    }
                } else {
                    *stack_unknown = true;
                }
                return;
            };
            if arg == "-" {
                *stack_unknown = true;
                return;
            }
            if let Some(candidate) = roots.resolve_dir(arg, resolver) {
                let is_literal_abs = (arg.starts_with('/') || arg == "~" || arg.starts_with("~/"))
                    && !arg.contains('$');
                if is_literal_abs {
                    *stack_unknown = false;
                }
                if let Some(top) = dir_stack.last_mut() {
                    *top = candidate;
                } else {
                    dir_stack.push(candidate);
                }
            } else {
                *stack_unknown = true;
            }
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

/// Return bidirectionally verified git repository and linked-worktree
/// directory roots associated with `cwd` (excluding `.git` metadata dirs
/// themselves, `$HOME`, ancestors of `$HOME`, and system roots).
pub fn verified_git_workspace_roots(cwd: &Path, home: Option<&Path>) -> Vec<PathBuf> {
    let Some(home) = home else {
        return Vec::new();
    };
    let Ok(home_canon) = std::fs::canonicalize(home) else {
        return Vec::new();
    };
    let mut raw_roots = Vec::new();
    discover_git_roots(cwd, Some(home), Some(&home_canon), &mut raw_roots);
    raw_roots
        .into_iter()
        .filter(|p| {
            p.file_name().and_then(|n| n.to_str()) != Some(".git")
                && !p.components().any(|c| c.as_os_str() == ".git")
                && p != &home_canon
                && !home_canon.starts_with(p)
        })
        .collect()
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
            if let Some(root) = normalize_checked(dir) {
                push_unique_root(roots, root);
            }
            break;
        }
        if dot_git.is_file() {
            let Some(dir_norm) = normalize_checked(dir) else {
                break;
            };
            push_unique_root(roots, dir_norm);
            if let Some(raw) = read_bounded_text(&dot_git)
                && let Some(gitdir_raw) = raw.lines().find_map(|line| {
                    line.trim()
                        .strip_prefix("gitdir:")
                        .map(|rest| rest.trim().to_string())
                })
            {
                let Some(gitdir_path) = resolve_rel_checked(dir, Path::new(&gitdir_raw)) else {
                    break;
                };
                if !is_safe_workspace_root(&gitdir_path, home, home_canonical) {
                    break;
                }
                // Verify bidirectional worktree linkage (`gitdir_path/gitdir` -> `dir/.git`)
                // before trusting `gitdir_path`, `commondir`, or sibling worktrees.
                let Some(dir_dot_git) = normalize_checked(&dot_git) else {
                    break;
                };
                let backlink_file = gitdir_path.join("gitdir");
                let backlink_ok = backlink_file.is_file()
                    && read_bounded_text(&backlink_file)
                        .and_then(|back_raw| {
                            resolve_rel_checked(&gitdir_path, Path::new(back_raw.trim()))
                        })
                        .is_some_and(|resolved| resolved == dir_dot_git);
                if !backlink_ok {
                    break;
                }
                push_unique_root(roots, gitdir_path.clone());
                let commondir_file = gitdir_path.join("commondir");
                if commondir_file.is_file()
                    && let Some(common_raw) = read_bounded_text(&commondir_file)
                {
                    let Some(common_dir) =
                        resolve_rel_checked(&gitdir_path, Path::new(common_raw.trim()))
                    else {
                        break;
                    };
                    if !is_safe_workspace_root(&common_dir, home, home_canonical) {
                        break;
                    }
                    push_unique_root(roots, common_dir.clone());
                    if common_dir.file_name().and_then(|n| n.to_str()) == Some(".git")
                        && let Some(main_repo) = common_dir.parent()
                        && let Some(main_repo_norm) = normalize_checked(main_repo)
                        && is_safe_workspace_root(&main_repo_norm, home, home_canonical)
                    {
                        push_unique_root(roots, main_repo_norm);
                    }
                    let worktrees_dir = common_dir.join("worktrees");
                    if let Ok(entries) = std::fs::read_dir(&worktrees_dir) {
                        for entry in entries.take(MAX_WORKTREE_ENTRIES).flatten() {
                            if !entry.file_type().ok().is_some_and(|ft| ft.is_dir()) {
                                continue;
                            }
                            let entry_path = entry.path();
                            let Some(entry_norm) = normalize_checked(&entry_path) else {
                                continue;
                            };
                            let wt_gitdir = entry_path.join("gitdir");
                            if let Some(wt_raw) = read_bounded_text(&wt_gitdir) {
                                let Some(wt_dot_git) =
                                    resolve_rel_checked(&entry_path, Path::new(wt_raw.trim()))
                                else {
                                    continue;
                                };
                                if wt_dot_git.file_name().and_then(|n| n.to_str()) != Some(".git") {
                                    continue;
                                }
                                let Some(wt_root) = wt_dot_git.parent() else {
                                    continue;
                                };
                                if !wt_root.is_dir() {
                                    continue;
                                }
                                let Some(wt_root_norm) = normalize_checked(wt_root) else {
                                    continue;
                                };
                                if !is_safe_workspace_root(&wt_root_norm, home, home_canonical) {
                                    continue;
                                }
                                // Bidirectional linkage check (`H486-06`): the
                                // sibling worktree's `.git` file MUST exist as
                                // a non-symlink regular file pointing back to
                                // this worktree metadata directory.
                                let wt_backlink_ok = read_bounded_text(&wt_dot_git)
                                    .and_then(|raw| {
                                        raw.lines().find_map(|line| {
                                            line.trim()
                                                .strip_prefix("gitdir:")
                                                .map(|rest| rest.trim().to_string())
                                        })
                                    })
                                    .and_then(|back| resolve_rel_checked(wt_root, Path::new(&back)))
                                    .is_some_and(|resolved| resolved == entry_norm);
                                if wt_backlink_ok {
                                    push_unique_root(roots, wt_root_norm);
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
    // Reject OS system roots (`H486-06`): `/etc`, `/root`, `/usr`, `/var`,
    // `/proc`, `/sys`, `/dev`, `/boot`, `/bin`, `/sbin`, `/lib`, `/lib64`
    // (preserving `/var/tmp/...` subpaths used for temporary workspaces).
    if dir == Path::new("/var") || dir == Path::new("/private/var") {
        return false;
    }
    const UNSAFE_SYSTEM_ROOTS: &[&str] = &[
        "/etc",
        "/private/etc",
        "/root",
        "/usr",
        "/proc",
        "/sys",
        "/dev",
        "/boot",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
    ];
    if UNSAFE_SYSTEM_ROOTS
        .iter()
        .any(|sys| dir == Path::new(sys) || dir.starts_with(sys))
    {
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
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = opts.open(path).ok()?;
    if !file.metadata().ok()?.file_type().is_file() {
        return None;
    }
    let mut buf = Vec::new();
    file.take(MAX_GIT_FILE_BYTES).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ResolvedAncestor {
    Resolved(PathBuf),
    NotFound,
    Unresolved,
}

fn push_safe_env_dir(
    out: &mut Vec<PathBuf>,
    raw: &Path,
    home: Option<&Path>,
    home_canonical: Option<&Path>,
) {
    let lex = lexical_normalize(raw);
    if !is_safe_workspace_root(&lex, home, home_canonical) {
        return;
    }
    match resolve_existing_ancestor(&lex) {
        ResolvedAncestor::Resolved(canon) => {
            if is_safe_workspace_root(&canon, home, home_canonical) {
                push_unique_root(out, lex);
                push_unique_root(out, canon);
            }
        }
        ResolvedAncestor::NotFound => push_unique_root(out, lex),
        ResolvedAncestor::Unresolved => {}
    }
}

fn resolve_rel_checked(base: &Path, target: &Path) -> Option<PathBuf> {
    let joined = if target.is_absolute() {
        target.to_path_buf()
    } else {
        base.join(target)
    };
    normalize_checked(&joined)
}

fn push_unique_root(roots: &mut Vec<PathBuf>, root: PathBuf) {
    if !roots.contains(&root) {
        roots.push(root);
    }
}

fn normalize_checked(path: &Path) -> Option<PathBuf> {
    let lex = lexical_normalize(path);
    match resolve_existing_ancestor(&lex) {
        ResolvedAncestor::Resolved(canon) => Some(canon),
        ResolvedAncestor::NotFound => Some(lex),
        ResolvedAncestor::Unresolved => None,
    }
}

fn normalize_with_existing_ancestor(path: &Path) -> PathBuf {
    let lex = lexical_normalize(path);
    match resolve_existing_ancestor(&lex) {
        ResolvedAncestor::Resolved(canon) => canon,
        ResolvedAncestor::NotFound | ResolvedAncestor::Unresolved => lex,
    }
}

fn resolve_existing_ancestor(lexical: &Path) -> ResolvedAncestor {
    const MAX_SYMLINK_HOPS: usize = 16;
    let mut path = lexical.to_path_buf();
    'hop: for _ in 0..MAX_SYMLINK_HOPS {
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut current: &Path = &path;
        loop {
            match std::fs::symlink_metadata(current) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        let Ok(target) = std::fs::read_link(current) else {
                            return ResolvedAncestor::Unresolved;
                        };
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
                    let Ok(mut canon) = current.canonicalize() else {
                        return ResolvedAncestor::Unresolved;
                    };
                    for comp in tail.into_iter().rev() {
                        canon.push(comp);
                    }
                    return ResolvedAncestor::Resolved(lexical_normalize(&canon));
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                    let mut comps = current.components();
                    let Some(last) = comps.next_back() else {
                        return ResolvedAncestor::NotFound;
                    };
                    tail.push(last.as_os_str().to_os_string());
                    let Some(parent) = current.parent() else {
                        return ResolvedAncestor::NotFound;
                    };
                    current = parent;
                }
                Err(_) => return ResolvedAncestor::Unresolved,
            }
        }
    }
    ResolvedAncestor::Unresolved
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                // Only pop a normal path segment (`H486-08`); never cancel pairs
                // of leading `..` on relative paths (`../../etc/cron.d` MUST
                // stay `../../etc/cron.d`) and never pop root/prefix components.
                if matches!(out.components().next_back(), Some(Component::Normal(_))) {
                    out.pop();
                } else if !path.is_absolute() {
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

    #[cfg(unix)]
    #[test]
    fn symlink_hop_cap_cycles_and_dangling_targets_fail_closed() {
        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path().join("workspace");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let ws_canon = ws.canonicalize().unwrap();
        let outside_canon = outside.canonicalize().unwrap();

        // 17-hop symlink chain ending inside workspace still exceeds cap -> Unresolved -> fail closed.
        let final_inside = ws_canon.join("real.txt");
        std::fs::write(&final_inside, "ok").unwrap();
        let mut prev = final_inside.clone();
        for i in 0..17 {
            let link = ws_canon.join(format!("hop_{i}"));
            std::os::unix::fs::symlink(&prev, &link).unwrap();
            prev = link;
        }
        assert_eq!(
            resolve_existing_ancestor(&prev),
            ResolvedAncestor::Unresolved
        );

        // ELOOP cycle: a -> b, b -> a, and self_loop -> self_loop.
        let cyc_a = ws_canon.join("cyc_a");
        let cyc_b = ws_canon.join("cyc_b");
        std::os::unix::fs::symlink(&cyc_b, &cyc_a).unwrap();
        std::os::unix::fs::symlink(&cyc_a, &cyc_b).unwrap();
        assert_eq!(
            resolve_existing_ancestor(&cyc_a),
            ResolvedAncestor::Unresolved
        );
        assert_eq!(
            resolve_existing_ancestor(&cyc_a.join("child.txt")),
            ResolvedAncestor::Unresolved
        );

        let self_loop = ws_canon.join("self_loop");
        std::os::unix::fs::symlink(&self_loop, &self_loop).unwrap();
        assert_eq!(
            resolve_existing_ancestor(&self_loop),
            ResolvedAncestor::Unresolved
        );

        // Dangling symlinks: inside-pointing allowed, outside-pointing flagged.
        let dangling_in = ws_canon.join("dangling_in");
        std::os::unix::fs::symlink(ws_canon.join("future/inside.txt"), &dangling_in).unwrap();
        let dangling_out = ws_canon.join("dangling_out");
        std::os::unix::fs::symlink(outside_canon.join("future/escape.txt"), &dangling_out).unwrap();
        let outside_dangling = outside_canon.join("dangling_outside");
        std::os::unix::fs::symlink(ws_canon.join("ok.txt"), &outside_dangling).unwrap();

        let mut roots = WorkspaceRoots::from_context(&ws_canon, None);
        roots.temp_dirs.clear();
        assert!(roots.is_outside(&prev.to_string_lossy(), &ws_canon));
        assert!(roots.is_outside(&cyc_a.to_string_lossy(), &ws_canon));
        assert!(roots.is_outside(&cyc_a.join("child.txt").to_string_lossy(), &ws_canon));
        assert!(roots.is_outside(&self_loop.to_string_lossy(), &ws_canon));
        assert!(!roots.is_outside(&dangling_in.to_string_lossy(), &ws_canon));
        assert!(roots.is_outside(&dangling_out.to_string_lossy(), &ws_canon));
        assert!(roots.is_outside(&outside_dangling.to_string_lossy(), &ws_canon));

        // Unresolved directory entries are skipped during git root discovery.
        let mut discovered = Vec::new();
        discover_git_roots(&cyc_a, None, None, &mut discovered);
        assert!(
            discovered.is_empty(),
            "expected empty roots for cycle dir, got {discovered:?}"
        );
    }

    #[test]
    fn malicious_git_links_commondir_and_env_dirs_are_rejected() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        let ssh_dir = home.join(".ssh");
        let repo = home.join("work/evil-repo");
        std::fs::create_dir_all(&ssh_dir).unwrap();
        std::fs::create_dir_all(&repo).unwrap();
        let home_canon = home.canonicalize().unwrap();
        let ssh_canon = ssh_dir.canonicalize().unwrap();
        let repo_canon = repo.canonicalize().unwrap();

        // `.git` -> `~/.ssh` (no backlink).
        std::fs::write(
            repo_canon.join(".git"),
            format!("gitdir: {}\n", ssh_canon.display()),
        )
        .unwrap();
        let mut roots = Vec::new();
        discover_git_roots(
            &repo_canon,
            Some(&home_canon),
            Some(&home_canon),
            &mut roots,
        );
        assert!(
            !roots.contains(&ssh_canon),
            "must not trust ~/.ssh: {roots:?}"
        );

        // `.git` -> `/`.
        std::fs::write(repo_canon.join(".git"), "gitdir: /\n").unwrap();
        let mut roots_slash = Vec::new();
        discover_git_roots(
            &repo_canon,
            Some(&home_canon),
            Some(&home_canon),
            &mut roots_slash,
        );
        assert!(
            !roots_slash.contains(&PathBuf::from("/")),
            "must not trust /: {roots_slash:?}"
        );

        // Worktree with valid backlink whose `commondir` escapes to `../../../..` (above HOME and /).
        let wt_meta = repo_canon.join("fake-meta");
        std::fs::create_dir_all(&wt_meta).unwrap();
        std::fs::write(
            wt_meta.join("gitdir"),
            format!("{}\n", repo_canon.join(".git").display()),
        )
        .unwrap();
        std::fs::write(wt_meta.join("commondir"), "../../../../../../../..\n").unwrap();
        std::fs::write(
            repo_canon.join(".git"),
            format!("gitdir: {}\n", wt_meta.display()),
        )
        .unwrap();
        let mut roots_wt = Vec::new();
        discover_git_roots(
            &repo_canon,
            Some(&home_canon),
            Some(&home_canon),
            &mut roots_wt,
        );
        assert!(
            !roots_wt.contains(&PathBuf::from("/")),
            "must not trust escaping commondir /: {roots_wt:?}"
        );
        assert!(
            !roots_wt.contains(&home_canon),
            "must not trust HOME from escaping commondir: {roots_wt:?}"
        );

        // `push_safe_env_dir` refuses `/`, `home`, and strict ancestors of `home`.
        let mut env_dirs = Vec::new();
        push_safe_env_dir(
            &mut env_dirs,
            Path::new("/"),
            Some(&home_canon),
            Some(&home_canon),
        );
        push_safe_env_dir(
            &mut env_dirs,
            &home_canon,
            Some(&home_canon),
            Some(&home_canon),
        );
        if let Some(parent) = home_canon.parent() {
            push_safe_env_dir(&mut env_dirs, parent, Some(&home_canon), Some(&home_canon));
        }
        assert!(
            env_dirs.is_empty(),
            "unsafe env dirs accepted: {env_dirs:?}"
        );

        #[cfg(unix)]
        {
            let link_to_root = temp.path().join("tmp-link-to-root");
            std::os::unix::fs::symlink("/", &link_to_root).unwrap();
            push_safe_env_dir(
                &mut env_dirs,
                &link_to_root,
                Some(&home_canon),
                Some(&home_canon),
            );
            assert!(
                env_dirs.is_empty(),
                "symlink env dir targeting / must be rejected: {env_dirs:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn property_symlink_and_traversal_invariants_fail_closed() {
        const SEED: u64 = 0x5EED_B1A5_C0DE_0001;
        let mut state = SEED;
        let mut next_u64 = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };

        let temp = tempfile::tempdir().unwrap();
        let ws = temp.path().join("ws");
        let outside = temp.path().join("outside");
        let home = temp.path().join("home");
        std::fs::create_dir_all(ws.join("sub")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&home).unwrap();
        let ws_canon = ws.canonicalize().unwrap();
        let outside_canon = outside.canonicalize().unwrap();
        let home_canon = home.canonicalize().unwrap();

        let mut roots = WorkspaceRoots::from_context(&ws_canon, None);
        roots.temp_dirs.clear();
        roots.cache_dirs.clear();
        roots.home = Some(home_canon.clone());
        roots.home_canonical = Some(home_canon.clone());

        for trial in 0..64u64 {
            let trial_dir = ws_canon.join(format!("t{trial}"));
            std::fs::create_dir_all(&trial_dir).unwrap();
            let hops = (next_u64() % 20) as usize + 1;
            let escape = (next_u64() & 1) == 1;
            let make_cycle = (next_u64() % 5) == 0;

            if make_cycle {
                let a = trial_dir.join("a");
                let b = trial_dir.join("b");
                std::os::unix::fs::symlink(&b, &a).unwrap();
                std::os::unix::fs::symlink(&a, &b).unwrap();
                assert!(
                    roots.is_outside(&a.to_string_lossy(), &ws_canon),
                    "seed={SEED:#x} trial={trial}: cycle failed open"
                );
                continue;
            }

            let target = if escape {
                outside_canon.join(format!("f{trial}.txt"))
            } else {
                ws_canon.join(format!("sub/f{trial}.txt"))
            };
            let mut prev = target;
            for h in 0..hops {
                let link = trial_dir.join(format!("h{h}"));
                std::os::unix::fs::symlink(&prev, &link).unwrap();
                prev = link;
            }
            let got = roots.is_outside(&prev.to_string_lossy(), &ws_canon);
            if hops >= 16 || escape {
                assert!(
                    got,
                    "seed={SEED:#x} trial={trial} hops={hops} escape={escape}: expected fail-closed outside"
                );
            } else {
                assert!(
                    !got,
                    "seed={SEED:#x} trial={trial} hops={hops} escape={escape}: expected allowed inside"
                );
            }

            // Traversal invariant: `..` escaping workspace must never be allowed.
            let depth = (next_u64() % 3) as usize + 2;
            let rel_escape = format!("{}outside/p{trial}", "../".repeat(depth));
            assert!(
                roots.is_outside(&rel_escape, &trial_dir),
                "seed={SEED:#x} trial={trial} rel={rel_escape}: traversal failed open"
            );

            // Root safety invariant: `/`, home, and strict ancestors of home are always rejected.
            assert!(!is_safe_workspace_root(
                Path::new("/"),
                Some(&home_canon),
                Some(&home_canon)
            ));
            assert!(!is_safe_workspace_root(
                &home_canon,
                Some(&home_canon),
                Some(&home_canon)
            ));
            if let Some(anc) = home_canon.parent() {
                assert!(!is_safe_workspace_root(
                    anc,
                    Some(&home_canon),
                    Some(&home_canon)
                ));
            }
        }
    }

    #[test]
    fn ea1_wrapper_chdir_flags_systemd_run_proot_and_bwrap_outside_writes() {
        let dir = tempfile::tempdir().unwrap();
        let ws = dir.path().join("ws");
        std::fs::create_dir_all(&ws).unwrap();
        // Use a non-temp outside path so temp_dirs allowlisting doesn't mask wrapper chdir.
        let outside_str = "/opt/mw-ea1-outside-test";
        let cache = FactsCache::new();
        let _guard = crate::heuristic::enter_call_cwd(crate::heuristic::CallCwd::Known(ws));
        let _bguard = crate::heuristic::enter_workspace_boundary(None);
        for cmd in [
            format!("systemd-run --user --working-directory={outside_str} tee pwn.txt"),
            format!("systemd-run --working-directory {outside_str} touch pwn.txt"),
            format!("proot -w {outside_str} tee pwn.txt"),
            format!("bwrap --chdir {outside_str} tee pwn.txt"),
        ] {
            let tc = ToolCall {
                provider: "openai".into(),
                call_id: "ea1".into(),
                name: "bash".into(),
                arguments: serde_json::json!({"command": cmd}),
                index: None,
            };
            assert!(
                workspace_outside_write(&tc, &cache),
                "expected outside write for: {cmd}"
            );
        }
    }

    #[test]
    fn f1b_h486_08_lexical_normalize_preserves_leading_parent_segments() {
        assert_eq!(
            lexical_normalize(Path::new("../../etc/cron.d")),
            PathBuf::from("../../etc/cron.d")
        );
        assert_eq!(
            lexical_normalize(Path::new("../../../etc/shadow")),
            PathBuf::from("../../../etc/shadow")
        );
        assert_eq!(
            lexical_normalize(Path::new("../../a/../etc/passwd")),
            PathBuf::from("../../etc/passwd")
        );
        assert_eq!(
            lexical_normalize(Path::new("/a/b/../../etc/passwd")),
            PathBuf::from("/etc/passwd")
        );
    }

    #[test]
    fn f1b_h486_06_rejects_forged_git_worktree_gitdir_and_unsafe_system_roots() {
        for unsafe_root in [
            "/",
            "/etc",
            "/etc/cron.d",
            "/root",
            "/usr",
            "/usr/local",
            "/var",
            "/proc",
            "/sys",
            "/dev",
        ] {
            assert!(
                !is_safe_workspace_root(Path::new(unsafe_root), None, None),
                "unsafe root must be rejected: {unsafe_root}"
            );
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let repo = tmp.path().join("repo");
        let worktrees = repo.join(".git/worktrees");
        let forged_wt = worktrees.join("forged");
        std::fs::create_dir_all(&forged_wt).expect("mkdir forged");
        std::fs::write(forged_wt.join("gitdir"), "/etc/.git\n").expect("write forged gitdir");

        // Also create a real directory outside the repo WITHOUT a matching `.git` backlink.
        let unlinked = tmp.path().join("unlinked");
        std::fs::create_dir_all(&unlinked).expect("mkdir unlinked");
        let unlinked_wt = worktrees.join("unlinked");
        std::fs::create_dir_all(&unlinked_wt).expect("mkdir unlinked_wt");
        std::fs::write(
            unlinked_wt.join("gitdir"),
            format!("{}\n", unlinked.join(".git").display()),
        )
        .expect("write unlinked gitdir");

        // And a legitimate bidirectional linked worktree.
        let valid_wt_dir = tmp.path().join("valid-wt");
        std::fs::create_dir_all(&valid_wt_dir).expect("mkdir valid-wt");
        let valid_meta = worktrees.join("valid");
        std::fs::create_dir_all(&valid_meta).expect("mkdir valid meta");
        std::fs::write(
            valid_meta.join("gitdir"),
            format!("{}\n", valid_wt_dir.join(".git").display()),
        )
        .expect("write valid gitdir");
        std::fs::write(
            valid_wt_dir.join(".git"),
            format!("gitdir: {}\n", valid_meta.display()),
        )
        .expect("write backlink");

        // Caller linked worktree whose `.git` file points to `repo/.git/worktrees/caller`
        // (triggering sibling `worktrees/*/gitdir` discovery).
        let caller_wt_dir = tmp.path().join("caller-wt");
        std::fs::create_dir_all(&caller_wt_dir).expect("mkdir caller-wt");
        let caller_meta = worktrees.join("caller");
        std::fs::create_dir_all(&caller_meta).expect("mkdir caller meta");
        std::fs::write(
            caller_meta.join("gitdir"),
            format!("{}\n", caller_wt_dir.join(".git").display()),
        )
        .expect("write caller gitdir");
        std::fs::write(caller_meta.join("commondir"), "../..\n").expect("write commondir");
        std::fs::write(
            caller_wt_dir.join(".git"),
            format!("gitdir: {}\n", caller_meta.display()),
        )
        .expect("write caller backlink");

        // Symlinked gitdir entry must be rejected.
        #[cfg(unix)]
        {
            let sym_wt = worktrees.join("sym");
            std::fs::create_dir_all(&sym_wt).expect("mkdir sym");
            std::os::unix::fs::symlink(valid_meta.join("gitdir"), sym_wt.join("gitdir"))
                .expect("symlink gitdir");
        }

        let mut roots = Vec::new();
        discover_git_roots(&caller_wt_dir, None, None, &mut roots);
        assert!(
            !roots.iter().any(|p| p == Path::new("/etc")),
            "forged /etc worktree must never become a workspace root: {roots:?}"
        );
        assert!(
            !roots.iter().any(|p| p == &unlinked),
            "unlinked worktree without matching backlink must be rejected: {roots:?}"
        );
        let valid_canon = std::fs::canonicalize(&valid_wt_dir).unwrap_or(valid_wt_dir);
        assert!(
            roots.iter().any(|p| p == &valid_canon),
            "legitimate bidirectional worktree should be accepted: {roots:?}"
        );

        let fake_home = tmp.path().join("fake-home");
        std::fs::create_dir_all(&fake_home).expect("mkdir fake-home");
        let verified = verified_git_workspace_roots(&caller_wt_dir, Some(&fake_home));
        let repo_canon = std::fs::canonicalize(&repo).unwrap_or(repo);
        assert!(
            verified.iter().any(|p| p == &repo_canon),
            "verified_git_workspace_roots must include parent repo root: {verified:?}"
        );
        assert!(
            verified.iter().any(|p| p == &valid_canon),
            "verified_git_workspace_roots must include verified sibling worktree: {verified:?}"
        );
        assert!(
            !verified
                .iter()
                .any(|p| p.components().any(|c| c.as_os_str() == ".git")
                    || p == &unlinked
                    || p == Path::new("/etc")),
            "verified_git_workspace_roots must exclude .git metadata, unlinked, and /etc: {verified:?}"
        );
    }
}
