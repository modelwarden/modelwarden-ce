//! The installed copy of a ModelWarden guard plugin that Codex or Claude Code
//! runs its hooks from (review #23472, #23524; review #23473). reviewer's
//! Codex Windows Phase 0 row M1C, 2026-11-30. Part of `agent_plugin_switch_off`
//! (the hard tier) and `agent_plugin_config_edit` (the judge tier): a write
//! into the copy switches the plugin off, so it is that row's own promise and
//! takes that row's setting.
//!
//! Codex 0.169 and later hash every file of an installed plugin. One added or
//! changed file makes every later hook `modified`, and Codex then skips those
//! hooks without an error, so tool calls run unchecked. Claude Code runs its
//! hooks from the same kind of copy. Only the harness's own CLI (`codex plugin
//! add`, `claude plugin update`) or ModelWarden's Codex controller changes it,
//! and none of them names the copy on its command line.
//!
//! A path is in a copy ([`is_install_copy`]) when its components hold
//! `plugins`, `cache` and then exactly one of [`MARKETPLACES`], under any
//! prefix: a call can't show the client's `CODEX_HOME` or `CLAUDE_CONFIG_DIR`.
//! reviewer's 14-day count (#23520) found 0 tool writes into such a path, under
//! the default homes or any other. The root itself counts; its ancestors do
//! not (deleting `plugins/cache` or a whole agent home is the stated limit,
//! as for `~/.codex` in `plugin_switch_off`).
//!
//! - **The hard tier** ([`writes_install_copy`]): an editor write, a shell
//!   write effect, a mode or owner change, a literal Python write, or a
//!   PowerShell or cmd write verb, onto a path in a copy as written (`..` kept,
//!   as everywhere in the plugin rows).
//!   - **Each target is read in its own folder** (review #23730 items 1 and 6):
//!     a relative one is joined to the folder its command runs in, which is
//!     the call's own, moved by a literal `cd`, `pushd`, `Set-Location` or
//!     `env -C` before it. A subshell's move ends with the subshell, so
//!     `(cd <copy> && sha256sum hooks/*) > sums.txt` writes where it started,
//!     and a copy's parent is no way around a block.
//!   - **A command substitution in a target can't be read** (item 3,
//!     #23755): `> "/tmp/s-$(basename <copy>).txt"` is never a block.
//!   - **A PowerShell or cmd verb counts by its target** (item 2): its path
//!     parameter or positional path, not a copy named in a value.
//!   - **PowerShell in a POSIX-named tool** (item 4): Codex sends a Windows
//!     client's PowerShell through `shell` and `exec_command`, so the cmdlets
//!     and Windows-only verbs are read there too, outside heredoc bodies,
//!     which are data (review #23802 item 1). `rm`, `mv`, `cp` and `tee` keep
//!     their POSIX reading.
//!   - **A nested `powershell -Command` or `cmd /c` is read** (workflow
//!     #23841), as Codex on Windows sends `["powershell.exe", "-Command",
//!     "…"]` once its argv is joined. `-EncodedCommand` is not decoded.
//!   - **A `workdir` argument is a second folder** (#23802 item 2): Codex
//!     has the model set it rather than `cd`. It only adds readings; the
//!     call's validated folder stays.
//!   - **A nested POSIX script is read like the command itself** (round 5,
//!     review #24003): the script a `sh -c`, `bash -lc`, `sudo bash -c`,
//!     `eval` or `su -c` runs, as the facts' wrapper resolver finds it, gets
//!     the same syntax readings (its `cd`s, assignments, and `~` or variable
//!     targets) from the folder its shell starts in, [`NESTED_SHELLS`]
//!     levels deep. Codex's `shell` function sends every command as
//!     `["bash", "-lc", "…"]`. A double-quoted script is read as written
//!     (`$VAR` kept), as the same command given directly is. A `trap`
//!     handler is read from an unknown folder, since it runs later, and so is
//!     a login carrier's script (`sudo -i`, `su -`, and `su -c '…' -l`),
//!     which starts in the target account's home; an `env -C` or `sudo -D`
//!     after the login moves it from there, and any other carrier the facts
//!     walker knows to start its child elsewhere (`chroot`, `systemd-run`,
//!     `pkexec`, `unshare -w`) starts it in an unknown folder (round 6).
//! - **The judge tier** ([`judged_install_copy`]): everything the hard tier
//!   matches, plus what it can't prove:
//!   - a target that only the collapsed `..` reading puts in a copy, in a
//!     moved-to folder too;
//!   - a target whose glob could match a copy (item 5): `plugins/cache/
//!     modelwarden-*/…`, `plug*/cache/<marketplace>`;
//!   - a target whose value expands (a variable or substitution) and is tied
//!     to a copy, or is written in a folder in one;
//!   - a relative target in a folder this can't know, in a command naming a
//!     copy;
//!   - a program that writes into a folder argument naming a copy (`tar -C`,
//!     `unzip -d`, `rsync`, `find -delete`, an interpreter); `tar -C` and
//!     `unzip -d` read in the folder they run in, a copy included (round 6);
//!   - interpreter code that names a copy and a write;
//!   - in PowerShell or cmd, a verb this module doesn't know given a copy path;
//!   - a write fed through a pipe from a stage naming a copy (#23802 item 3):
//!     a PowerShell write verb with no literal target of its own
//!     (`Get-ChildItem <copy> | Remove-Item`, `… | % { Remove-Item $_ }`), or
//!     an `xargs` or `parallel` running anything but a read.
//! - **Limits:**
//!   - `**` is read as one component, and a path of bare wildcards outside
//!     an agent home (`/tmp/*/cache/*`) is not read as a copy.
//!   - `CDPATH` is not read, and a function's body is read in an unknown
//!     folder.
//!   - A `while read` loop fed by a pipe is not read as fed.
//!   - An unquoted heredoc body is expanded by the shell, so the engine keeps
//!     it in its normalized one-line reading, where a body naming a copy may
//!     go to the judge (never a Block).
//! - **Not matched:** reads, the marketplace and source folders, a script run
//!   whose own code writes into a copy (the call names only the script), and
//!   text that only mentions a copy: an editor write elsewhere whose content
//!   names one (6 such `Write` rows in reviewer's 14 days), or a Windows write
//!   verb's message (`Add-Content C:\log.txt "checked <copy>"`). An extracted
//!   Claude Code marketplace, the folder its hooks run from
//!   (`~/.local/share/modelwarden-cc…`), is the older `is_plugin_install`
//!   rule's in `plugin_switch_off.rs`, not this module's.
//! - **A bare marketplace name** counts only in interpreter code and only
//!   beside the `plugins` and `cache` parts, as a path joined from parts: a
//!   key such as `['modelwarden-cc-local']` in code reading Claude Code's
//!   plugin registry names no copy (review #23712, row 3).

use crate::command_ast::Span;
use crate::command_facts::syntax::{
    Budget, FactsCommand, FactsList, FactsListOp, FactsPipeline, FactsRedirection, FactsSimple,
    FactsWord, parse_tolerant,
};
use crate::command_facts::wrappers::{Payload, WordView};
use crate::command_facts::{
    CdBase, CommandFacts, Completeness, CompoundKind, Dialect, ExecContext, Execution, FactsCache,
    heuristic_input,
};
use crate::file_effects::{execution_effects, redirect_effect};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;

use super::interpreter_source::{FoundSource, python_sources};
use super::plugin_switch_off::editor_path_form;
use super::transcript_write::EDITOR_TOOLS;
use super::{CallCwd, current_call_cwd, lexical_path};

/// The marketplace folder names a guard plugin's installed copy sits under,
/// below `plugins/cache/`: the Codex plugin's, and the Claude Code plugin's
/// (current and older name), which Codex can also install from its
/// `.codex-plugin/plugin.json`.
pub(super) const MARKETPLACES: &[&str] = &[
    "modelwarden-codex-local",
    "modelwarden-cc-local",
    "modelwarden-cc-marketplace",
];

/// Programs that change a file's mode, owner, flags or attributes. A hook
/// script the harness can no longer read fails open.
const MODE_PROGRAMS: &[&str] = &[
    "chmod", "chown", "chgrp", "chattr", "setfacl", "setfattr", "xattr",
];

/// Programs that can write into a folder named in their arguments without a
/// file effect the facts list (an archive extracted with `-C`, a sync, an
/// interpreter given the folder). Judged, never blocked: most of them also
/// read. `find` counts only with an action that writes or runs.
const FOLDER_WRITERS: &[&str] = &[
    "tar",
    "bsdtar",
    "gtar",
    "unzip",
    "7z",
    "7za",
    "7zz",
    "cpio",
    "rsync",
    "git",
    "patch",
    "xargs",
    "curl",
    "wget",
    "npm",
    "pnpm",
    "pip",
    "pip3",
    "uv",
    "python",
    "python3",
    "node",
    "perl",
    "ruby",
    "php",
    "bun",
    "deno",
    "pwsh",
    "powershell",
];

/// `find` actions that delete, write or run something.
const FIND_ACTIONS: &[&str] = &[
    "-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprint0", "-fprintf", "-fls",
];

/// Text that marks a shell command as writing something (for a command whose
/// facts are incomplete).
const SHELL_WRITE_TOKENS: &[&str] = &[
    ">",
    "tee ",
    "cp ",
    "mv ",
    "rm ",
    "sed -i",
    "touch ",
    "mkdir ",
    "ln ",
    "chmod ",
    "install ",
    "dd ",
    "truncate ",
    "rsync ",
    "tar ",
    "unzip ",
];

/// Words in interpreter code that may change a file. With a copy named in the
/// same code, the judge sees it.
const WRITE_WORDS: &[&str] = &[
    "write",
    "unlink",
    "remove",
    "rmtree",
    "rename",
    "replace",
    "copy",
    "move",
    "mkdir",
    "makedirs",
    "chmod",
    "chown",
    "touch",
    "truncate",
    "symlink",
    "link",
    "shutil",
    "subprocess",
    "system",
    "popen",
    "spawn",
    "exec",
    "extract",
    "open(",
];

/// PowerShell and cmd verbs (and their aliases) that write, clear or create
/// the one path they are given, or change its access or properties.
const WINDOWS_CONTENT_VERBS: &[&str] = &[
    "set-content",
    "sc",
    "add-content",
    "ac",
    "out-file",
    "clear-content",
    "clc",
    "tee-object",
    "tee",
    "new-item",
    "ni",
    "set-acl",
    "set-itemproperty",
    "sp",
];

/// Verbs that delete or create every path they are given.
const WINDOWS_REMOVE_VERBS: &[&str] = &[
    "remove-item",
    "ri",
    "rm",
    "rmdir",
    "rd",
    "del",
    "erase",
    "md",
    "mkdir",
];

/// Verbs that move or rename: both ends change.
const WINDOWS_MOVE_VERBS: &[&str] = &[
    "move-item",
    "mi",
    "move",
    "mv",
    "rename-item",
    "rni",
    "ren",
    "rename",
];

/// Programs `xargs` or `parallel` may run on piped items that only read them.
const XARGS_READS: &[&str] = &[
    "echo",
    "printf",
    "cat",
    "head",
    "tail",
    "wc",
    "ls",
    "stat",
    "file",
    "grep",
    "rg",
    "du",
    "diff",
    "cmp",
    "readlink",
    "realpath",
    "basename",
    "dirname",
    "sha256sum",
    "sha1sum",
    "sha512sum",
    "md5sum",
    "b2sum",
    "cksum",
];

/// The aliases and cmd verbs that are no POSIX program's name: with the
/// cmdlets, the Windows verbs read in a POSIX-named tool's text.
const WINDOWS_ONLY_VERBS: &[&str] = &[
    "ni", "ri", "mi", "rni", "clc", "cpi", "del", "erase", "rd", "ren", "md", "move", "copy",
    "xcopy", "robocopy", "icacls", "attrib", "takeown",
];

/// PowerShell's path parameters and destination parameters (a parameter
/// name may be any prefix of one).
const WINDOWS_PATH_PARAMETERS: &[&str] = &["path", "literalpath", "lp", "pspath", "filepath"];
const WINDOWS_DESTINATION_PARAMETERS: &[&str] = &["destination", "destinationpath"];

/// PowerShell switch parameters: they take no value. Any other parameter
/// takes the word after it.
const WINDOWS_SWITCHES: &[&str] = &[
    "force",
    "recurse",
    "nonewline",
    "append",
    "whatif",
    "confirm",
    "passthru",
    "noclobber",
    "verbose",
    "debug",
    "asjob",
    "raw",
    "container",
    "usetransaction",
];

/// `icacls` options that change access.
const ICACLS_CHANGES: &[&str] = &[
    "grant",
    "deny",
    "remove",
    "setowner",
    "reset",
    "setintegritylevel",
    "inheritance",
    "restore",
    "substitute",
];

/// PowerShell's approved verbs that may change files: a `Verb-Noun` cmdlet
/// this module doesn't know, given a copy path in a POSIX-named tool's text,
/// is judged.
const POWERSHELL_CHANGE_VERBS: &[&str] = &[
    "add",
    "clear",
    "compress",
    "convertto",
    "copy",
    "disable",
    "enable",
    "expand",
    "export",
    "import",
    "install",
    "invoke",
    "join",
    "move",
    "new",
    "out",
    "register",
    "remove",
    "rename",
    "set",
    "split",
    "start",
    "unblock",
    "uninstall",
    "update",
];

/// PowerShell and cmd verbs that copy or extract: only their destination is
/// written.
const WINDOWS_COPY_VERBS: &[&str] = &[
    "copy-item",
    "cpi",
    "copy",
    "cp",
    "xcopy",
    "robocopy",
    "expand-archive",
];

/// PowerShell and cmd verbs that only read. A statement naming a copy that
/// starts with anything else is judged.
const WINDOWS_READ_VERBS: &[&str] = &[
    "get-content",
    "gc",
    "cat",
    "type",
    "get-childitem",
    "gci",
    "ls",
    "dir",
    "get-item",
    "gi",
    "test-path",
    "get-filehash",
    "select-string",
    "sls",
    "resolve-path",
    "get-acl",
    "measure-object",
    "write-output",
    "echo",
    "write-host",
    "findstr",
    "more",
    "tree",
    "cd",
    "chdir",
    "set-location",
    "sl",
    "push-location",
    "pushd",
    "pop-location",
    "popd",
    "codex",
    "claude",
];

/// Whether `path` names a guard plugin's installed copy or a path inside it:
/// its components hold `plugins`, `cache` and one of [`MARKETPLACES`]. Read
/// by text: `\` as `/`, case folded (Windows and macOS folders are not case
/// sensitive), empty and `.` components dropped, `..` kept as written.
pub(super) fn is_install_copy(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let components: Vec<&str> = lower
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    components.windows(3).any(|window| {
        window[0] == "plugins" && window[1] == "cache" && MARKETPLACES.contains(&window[2])
    })
}

/// The hard tier: a proved write, edit, delete, rename or mode change of a
/// path in an installed copy, each target read in the folder it is written
/// in.
pub(super) fn writes_install_copy(tc: &ToolCall) -> bool {
    let starts = start_folders(tc, &current_call_cwd());
    if is_editor(tc) {
        return super::path_candidates_from_tool_call(tc)
            .iter()
            .any(|path| {
                starts
                    .iter()
                    .any(|start| resolve(path, start).is_some_and(|path| hard_in_copy(&path)))
            });
    }
    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    if !may_name_copy(&text, &starts) {
        return false;
    }
    let cache = FactsCache::new();
    for found in python_sources(tc, &cache) {
        if let FoundSource::Source { text, .. } = found
            && crate::python_hazards::literal_file_accesses(&text)
                .iter()
                .any(|access| {
                    (access.writes || access.changes_tree) && is_install_copy(&access.path)
                })
        {
            return true;
        }
    }
    match dialect {
        Dialect::PosixShell => starts
            .iter()
            .any(|start| posix_writes(&text, start, &cache, NESTED_SHELLS)),
        Dialect::PowerShell | Dialect::WindowsCmd => starts.iter().any(|start| {
            windows_reading(&text, start)
                .iter()
                .any(|statement| windows_writes(statement, false))
        }),
        _ => false,
    }
}

/// The hard tier's POSIX reading of `text` run from `start`: its own writes,
/// the Windows statements in it, and each nested POSIX script, read the same
/// way from the folder its shell starts in, `depth` levels deep.
fn posix_writes(text: &str, start: &Base, cache: &FactsCache, depth: usize) -> bool {
    let facts = cache.get(Dialect::PosixShell, text);
    let folders = shell_folders(text, start);
    shell_writes(&facts, &folders, start)
        || posix_windows_statements(text, &facts, &folders, start)
            .iter()
            .any(|statement| windows_writes(statement, true))
        || (depth > 0
            && folders
                .scripts
                .iter()
                .any(|(script, base)| posix_writes(script, base, cache, depth - 1)))
}

/// The judge tier's POSIX reading, nested as [`posix_writes`] is. A nested
/// script's names and bindings are read in `context`: the texts around it
/// and its own, since an outer shell expands a double-quoted `$C` bound
/// there before the nested one runs (`C=<copy>; bash -c "cd $C && …"`, Reviewer
/// #24083). A script past the last level is the judge's.
fn posix_judged(text: &str, start: &Base, cache: &FactsCache, depth: usize, context: &str) -> bool {
    let facts = cache.get(Dialect::PosixShell, text);
    let folders = shell_folders(text, start);
    shell_judged(&facts, &folders, start, context)
        || posix_windows_statements(text, &facts, &folders, start)
            .iter()
            .any(|statement| windows_judged(statement, true, context))
        || folders.scripts.iter().any(|(script, base)| {
            depth == 0
                || posix_judged(
                    script,
                    base,
                    cache,
                    depth - 1,
                    &format!("{context}\n{script}"),
                )
        })
}

/// The judge tier: the hard tier's calls and those it can't prove (module
/// docs).
pub(super) fn judged_install_copy(tc: &ToolCall) -> bool {
    if writes_install_copy(tc) {
        return true;
    }
    let starts = start_folders(tc, &current_call_cwd());
    if is_editor(tc) {
        return super::path_candidates_from_tool_call(tc)
            .iter()
            .any(|path| {
                starts.iter().any(|start| {
                    resolve(path, start)
                        .is_some_and(|path| collapsed_in_copy(&path) || glob_may_be_copy(&path))
                })
            });
    }
    let Some((dialect, text)) = heuristic_input(tc) else {
        return false;
    };
    if !may_name_copy(&text, &starts) {
        return false;
    }
    let cache = FactsCache::new();
    for found in python_sources(tc, &cache) {
        if let FoundSource::Source { text, .. } = found
            && code_names_copy_and_write(&text)
        {
            return true;
        }
    }
    match dialect {
        Dialect::PosixShell => starts
            .iter()
            .any(|start| posix_judged(&text, start, &cache, NESTED_SHELLS, &text)),
        Dialect::PowerShell | Dialect::WindowsCmd => starts.iter().any(|start| {
            windows_reading(&text, start)
                .iter()
                .any(|statement| windows_judged(statement, false, &text))
        }),
        Dialect::InterpreterSource(_) => code_names_copy_and_write(&text),
        _ => false,
    }
}

fn is_editor(tc: &ToolCall) -> bool {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    EDITOR_TOOLS
        .iter()
        .any(|tool| name.eq_ignore_ascii_case(tool))
}

/// The folder a write is read in: known (absolute, under `~`, or relative to
/// the folder the call starts in, which is `""` when the call doesn't say
/// it) or unknown.
#[derive(Debug, Clone, PartialEq)]
enum Base {
    Known(String),
    Unknown,
}

/// The folder the call starts in.
fn start_folder(cwd: &CallCwd) -> Base {
    match cwd {
        CallCwd::Known(dir) => Base::Known(dir.to_string_lossy().into_owned()),
        _ => Base::Known(String::new()),
    }
}

/// The folders a call's relative paths are read in: the call's own, then a
/// string `workdir` argument's, joined to the call's when relative (Reviewer
/// #23802 item 2). Codex's own prompt has the model set `workdir` rather than
/// `cd`. The second folder only adds readings: the validated call folder
/// stays, never replaced by a model-written argument.
fn start_folders(tc: &ToolCall, cwd: &CallCwd) -> Vec<Base> {
    let start = start_folder(cwd);
    let workdir = tc
        .arguments
        .get("workdir")
        .and_then(serde_json::Value::as_str)
        .filter(|dir| !dir.trim().is_empty())
        .map(|dir| folder_join(&start, dir));
    std::iter::once(start).chain(workdir).collect()
}

/// The path `word` names when read in `base`: as written when the folder
/// doesn't matter to it (absolute, under `~`, a drive, or starting with a
/// variable or substitution, whose value may be absolute), joined to a known
/// folder when relative, and `None` when relative to a folder this can't
/// know.
fn resolve(word: &str, base: &Base) -> Option<String> {
    if word.is_empty() {
        return None;
    }
    if folder_independent(word) {
        return Some(word.to_string());
    }
    match base {
        Base::Known(folder) if folder.is_empty() => Some(word.to_string()),
        Base::Known(folder) => Some(format!("{}/{word}", folder.trim_end_matches(['/', '\\']))),
        Base::Unknown => None,
    }
}

fn folder_independent(word: &str) -> bool {
    let bytes = word.as_bytes();
    word.starts_with(['/', '\\', '~', '$', '`'])
        || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

/// The folder after a move from `base` into `dir`.
fn folder_join(base: &Base, dir: &str) -> Base {
    resolve(dir, base).map_or(Base::Unknown, Base::Known)
}

/// Whether a known folder is in a copy (either reading).
fn base_in_copy(base: &Base) -> bool {
    matches!(base, Base::Known(folder) if is_install_copy(folder) || collapsed_in_copy(folder))
}

/// The hard tier's reading of a path: as written (`..` kept), without the
/// bodies of command substitutions, since what they print can't be known
/// (`/tmp/sums-$(basename <copy>).txt` is the judge's at most, review #23755).
fn hard_in_copy(path: &str) -> bool {
    let form = editor_path_form(&without_substitutions(path));
    is_install_copy(&form) && collapsed_in_copy(&form)
}

/// `word` with each `$(…)` and `` `…` `` replaced by `_`.
fn without_substitutions(word: &str) -> String {
    let mut out = String::with_capacity(word.len());
    let mut chars = word.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '$' && chars.peek() == Some(&'(') {
            chars.next();
            let mut depth = 1usize;
            for inner in chars.by_ref() {
                match inner {
                    '(' => depth += 1,
                    ')' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
            }
            out.push('_');
        } else if ch == '`' && chars.clone().any(|inner| inner == '`') {
            for inner in chars.by_ref() {
                if inner == '`' {
                    break;
                }
            }
            out.push('_');
        } else {
            out.push(ch);
        }
    }
    out
}

/// A path only the collapsed `..` reading puts in a copy (the judge tier's
/// second reading, as in `plugin_switch_off`).
fn collapsed_in_copy(path: &str) -> bool {
    is_install_copy(&lexical_path(&path.replace('\\', "/")))
}

/// Whether the text names a marketplace folder at all.
fn names_marketplace(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    MARKETPLACES.iter().any(|name| lower.contains(name))
}

/// The cheap gate before any parse: every reading needs a marketplace name in
/// the text or in a start folder, or a glob that could match a copy.
fn may_name_copy(text: &str, starts: &[Base]) -> bool {
    names_marketplace(text)
        || starts
            .iter()
            .any(|start| matches!(start, Base::Known(folder) if names_marketplace(folder)))
        || (text.contains(['*', '?', '[', '{'])
            && text
                .split(|ch: char| {
                    ch.is_whitespace()
                        || matches!(
                            ch,
                            '"' | '\'' | '`' | ';' | '|' | '&' | '(' | ')' | '<' | '>' | '='
                        )
                })
                .any(glob_may_be_copy))
}

/// Whether a path with a glob (`*`, `?`, `[…]`, `{a,b}`) where a copy's
/// components would be could match one: three components in a row match
/// `plugins`, `cache` and a marketplace, one of them has a glob, and at most
/// one of them is a bare wildcard (`*`, `?`) unless an agent home (`.codex`,
/// `.claude`) comes before them. Limits: a path of bare wildcards elsewhere
/// (`/tmp/*/cache/*`) is not read as one, and `**` is one component.
fn glob_may_be_copy(path: &str) -> bool {
    let lower = path.replace('\\', "/").to_ascii_lowercase();
    let components: Vec<&str> = lower
        .split('/')
        .filter(|component| !component.is_empty() && *component != ".")
        .collect();
    // Whether an agent home comes before each folder, in one pass: a check
    // per window of every folder before it was quadratic in a long path
    // (review #24251).
    let mut seen = false;
    let home_before: Vec<bool> = components
        .iter()
        .map(|component| {
            let before = seen;
            seen |= matches!(*component, ".codex" | ".claude");
            before
        })
        .collect();
    #[cfg(test)]
    GLOB_STEPS.with(|steps| steps.set(steps.get() + components.len()));
    components.windows(3).enumerate().any(|(at, window)| {
        #[cfg(test)]
        GLOB_STEPS.with(|steps| {
            steps.set(
                steps.get()
                    + window
                        .iter()
                        .map(|component| component.len())
                        .sum::<usize>(),
            )
        });
        let bare = window
            .iter()
            .filter(|component| component.chars().all(|ch| matches!(ch, '*' | '?')))
            .count();
        let home = home_before[at];
        window.iter().any(|component| has_glob(component))
            && (bare <= 1 || home)
            && glob_matches(window[0], "plugins")
            && glob_matches(window[1], "cache")
            && MARKETPLACES
                .iter()
                .any(|name| glob_matches(window[2], name))
    })
}

fn has_glob(component: &str) -> bool {
    component.contains(['*', '?', '['])
        || (component.contains('{') && component.contains(',') && component.contains('}'))
}

/// Whether a glob component matches `name`: `*`, `?`, `[…]` (`!` or `^`
/// negates, `a-z` ranges) and up to four `{a,b}` groups (more are read as
/// literal text). A group is read as the union of its alternatives, carried
/// into the rest of the pattern, never by expanding every combination of the
/// groups' alternatives (review #24196: four groups of many alternatives made
/// one call cost their product), so the work is linear in the pattern. A
/// group this can't read exactly (an alternative holding `{`, `[` or `]`, or
/// a `[` class open before it) may match: the scan stays eligible for
/// review.
fn glob_matches(pattern: &str, name: &str) -> bool {
    let mut reach = vec![false; name.len() + 1];
    reach[0] = true;
    reach_through(pattern, name.as_bytes(), reach, 4).is_none_or(|reach| reach[name.len()])
}

/// The positions of `name` that `pattern` reaches from those in `reach`, or
/// `None` for a group this can't read exactly (see [`glob_matches`]).
fn reach_through(pattern: &str, name: &[u8], reach: Vec<bool>, groups: usize) -> Option<Vec<bool>> {
    // The group search below (`find`, `contains`) reads at most the pattern
    // once per level, and there are at most five levels (review #24260).
    #[cfg(test)]
    GLOB_STEPS.with(|steps| steps.set(steps.get() + pattern.len()));
    if groups > 0
        && let Some(open) = pattern.find('{')
        && let Some(close) = pattern[open..].find('}').map(|end| open + end)
        && pattern[open..close].contains(',')
    {
        let (head, body, tail) = (
            &pattern[..open],
            &pattern[open + 1..close],
            &pattern[close + 1..],
        );
        if opens_class(head.as_bytes()) || body.contains(['{', '[', ']']) {
            return None;
        }
        let before = advance(head.as_bytes(), name, reach);
        let mut after = vec![false; name.len() + 1];
        for alternative in body.split(',') {
            let reached = advance(alternative.as_bytes(), name, before.clone());
            for (slot, reached) in after.iter_mut().zip(reached) {
                *slot |= reached;
            }
        }
        return reach_through(tail, name, after, groups - 1);
    }
    Some(advance(pattern.as_bytes(), name, reach))
}

/// Whether `pattern` leaves a `[` class open (its `]` is further on).
fn opens_class(pattern: &[u8]) -> bool {
    let mut index = 0;
    while index < pattern.len() {
        #[cfg(test)]
        GLOB_STEPS.with(|steps| steps.set(steps.get() + 1));
        if pattern[index] == b'[' {
            // A closed class is skipped whole, so each byte is searched once
            // (review #24260: counted, so a rescan would show).
            let rest = pattern.get(index + 2..).unwrap_or_default();
            let end = rest.iter().position(|byte| *byte == b']');
            #[cfg(test)]
            GLOB_STEPS.with(|steps| {
                steps.set(steps.get() + end.map_or(rest.len(), |end| end + 1));
            });
            match end {
                Some(end) => index += 2 + end + 1,
                None => return true,
            }
        } else {
            index += 1;
        }
    }
    false
}

#[cfg(test)]
thread_local! {
    /// The work of the raw glob scan before any parse budget, on this
    /// thread: each pattern byte [`advance`] indexes and steps over, each
    /// folder the agent-home pass of [`glob_may_be_copy`] reads, the bytes
    /// of each window's three folders, the pattern each level of
    /// [`reach_through`] searches for a group, and each byte [`opens_class`]
    /// reads (review #24260). The library passes before the scan (`replace`,
    /// `to_ascii_lowercase`, `split`) are one pass over the text each and are
    /// not counted.
    static GLOB_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The positions of `name` a brace-free `pattern` reaches from those in
/// `reach`.
fn advance(pattern: &[u8], name: &[u8], mut reach: Vec<bool>) -> Vec<bool> {
    // The first `]` at or after each position, in one pass from the end, so
    // a class opener looks its `]` up instead of searching the rest of the
    // pattern: one search per unmatched opener was quadratic (review #24251).
    let mut closes = vec![None; pattern.len() + 1];
    for at in (0..pattern.len()).rev() {
        closes[at] = if pattern[at] == b']' {
            Some(at)
        } else {
            closes[at + 1]
        };
    }
    #[cfg(test)]
    GLOB_STEPS.with(|steps| steps.set(steps.get() + pattern.len()));
    let mut index = 0;
    while index < pattern.len() {
        #[cfg(test)]
        GLOB_STEPS.with(|steps| steps.set(steps.get() + 1));
        let mut next = vec![false; name.len() + 1];
        if pattern[index] == b'*' {
            if let Some(first) = reach.iter().position(|reached| *reached) {
                next[first..].iter_mut().for_each(|slot| *slot = true);
            }
            reach = next;
            index += 1;
            continue;
        }
        // One byte: `?`, a `[…]` class (a `]` first in it is a member), or a
        // literal (an unclosed `[` too).
        let close = (pattern[index] == b'[')
            .then(|| closes.get(index + 2).copied().flatten())
            .flatten();
        let matches = |byte: u8| match (pattern[index], close) {
            (b'?', _) => true,
            (b'[', Some(close)) => {
                let class = &pattern[index + 1..close];
                match class.first() {
                    Some(b'!' | b'^') => !class_has(&class[1..], byte),
                    _ => class_has(class, byte),
                }
            }
            (literal, _) => byte == literal,
        };
        for (at, byte) in name.iter().enumerate() {
            if reach[at] && matches(*byte) {
                next[at + 1] = true;
            }
        }
        reach = next;
        index = close.map_or(index + 1, |close| close + 1);
    }
    reach
}

fn class_has(class: &[u8], byte: u8) -> bool {
    let mut index = 0;
    while index < class.len() {
        if index + 2 < class.len() && class[index + 1] == b'-' {
            if (class[index]..=class[index + 2]).contains(&byte) {
                return true;
            }
            index += 3;
        } else {
            if class[index] == byte {
                return true;
            }
            index += 1;
        }
    }
    false
}

/// Whether any word of `text` (split at whitespace, quotes and shell or
/// language punctuation) is a path in a copy, or, with `bare_names`, a
/// marketplace name beside the `plugins` and `cache` parts (code that joins
/// the path from parts).
fn text_names_copy(text: &str, bare_names: bool) -> bool {
    let words = text
        .split(|ch: char| {
            ch.is_whitespace()
                || matches!(
                    ch,
                    '"' | '\''
                        | '`'
                        | '='
                        | ';'
                        | '|'
                        | '&'
                        | '('
                        | ')'
                        | '<'
                        | '>'
                        | ','
                        | '['
                        | ']'
                        | '{'
                        | '}'
                        | '+'
                )
        })
        .filter(|word| !word.is_empty())
        .collect::<Vec<_>>();
    if words
        .iter()
        .any(|word| is_install_copy(word) || collapsed_in_copy(word))
    {
        return true;
    }
    // Code that joins the path from parts (`join(home, 'plugins', 'cache',
    // 'modelwarden-codex-local')`): a bare marketplace name counts only beside
    // the `plugins` and `cache` parts (or a `…plugins/cache` word). Alone it is
    // a name, such as the `["modelwarden-cc-local"]` key of code reading
    // Claude Code's own plugin registry (review #23712, row 3).
    bare_names && {
        let has = |part: &str| words.iter().any(|word| word.eq_ignore_ascii_case(part));
        let cache_parts = (has("plugins") && has("cache"))
            || words.iter().any(|word| {
                word.to_ascii_lowercase()
                    .replace('\\', "/")
                    .trim_end_matches('/')
                    .ends_with("plugins/cache")
            });
        cache_parts && MARKETPLACES.iter().any(|name| has(name))
    }
}

fn code_names_copy_and_write(code: &str) -> bool {
    let lower = code.to_ascii_lowercase();
    text_names_copy(code, true) && WRITE_WORDS.iter().any(|word| lower.contains(word))
}

/// The most commands [`shell_folders`] visits in one call (a loop and a
/// function are walked twice); past it the rest is read as unknown and the
/// judge tier sees a command that names a copy.
const WALK_LIMIT: usize = 4096;

/// What a shell command's syntax says about its folders (review #23730 items 1
/// and 6): each write redirection with the folder the shell opens it in, and
/// each simple command's span with the folder its program runs in.
#[derive(Default)]
struct ShellFolders {
    /// Commands visited so far, against [`WALK_LIMIT`].
    visits: usize,
    /// Where each heredoc body sits in the text: data handed to a program,
    /// never statements of their own (review #23802 item 1).
    heredocs: Vec<Span>,
    /// A pipeline stage that names a copy feeds an `xargs` or `parallel`
    /// that runs anything but a read (review #23802 item 3).
    piped_copy: bool,
    /// The target as the syntax gives it (quotes removed, expansions
    /// verbatim), whether that is its value, and its folder.
    redirects: Vec<(String, bool, Base)>,
    /// Each nested POSIX script with the folder its shell starts in (round
    /// 5): only a script whose words are literal.
    scripts: Vec<(String, Base)>,
    /// The span, the folder, and whether that folder already counts an
    /// `env -C`.
    commands: Vec<(Span, Base, bool)>,
}

/// A command's folders from its syntax. A literal `cd`, `chdir`, `pushd` or
/// `Set-Location` moves the folder for what follows it in its list (after
/// `&&`, `;` or a line end; after `||` once the right side has run, as if the
/// move succeeded). A subshell, a pipeline stage, a background job and a
/// command substitution keep their moves to themselves. A move this can't
/// follow (a variable, `cd -`, `popd`, `eval`, `source`, a program word that
/// expands, a move inside an `if`, `case` or loop, a function that moves)
/// leaves the folder unknown.
fn shell_folders(text: &str, start: &Base) -> ShellFolders {
    let mut budget = Budget::for_input(text.len());
    let parse = parse_tolerant(text, &mut budget);
    let mut out = ShellFolders::default();
    walk_list(&parse.list, start.clone(), &mut out);
    out
}

/// Walks a list from `start`; returns the folder after it.
fn walk_list(list: &FactsList, start: Base, out: &mut ShellFolders) -> Base {
    let mut entry = start.clone();
    let mut after = start;
    for (index, pipeline) in list.pipelines.iter().enumerate() {
        let follows_or = index
            .checked_sub(1)
            .and_then(|previous| list.operators.get(previous))
            .is_some_and(|operator| *operator == FactsListOp::Or);
        // The right side of `||` runs only where the left one failed.
        if !follows_or {
            entry = after.clone();
        }
        let background = list
            .operators
            .get(index)
            .or(list.trailing_operator.as_ref())
            .is_some_and(|operator| *operator == FactsListOp::Background);
        let exit = walk_pipeline(pipeline, &entry, background, out);
        after = if !follows_or {
            exit
        } else if exit == entry {
            after
        } else {
            Base::Unknown
        };
    }
    after
}

fn walk_pipeline(
    pipeline: &FactsPipeline,
    entry: &Base,
    background: bool,
    out: &mut ShellFolders,
) -> Base {
    let alone = pipeline.commands.len() == 1 && !background;
    let mut exit = entry.clone();
    let mut upstream_copy = false;
    let heredocs = out.heredocs.len();
    for (index, command) in pipeline.commands.iter().enumerate() {
        if upstream_copy && runs_items_through_a_writer(command) {
            out.piped_copy = true;
        }
        upstream_copy |= command_names_copy(command, entry);
        let after = walk_command(command, entry, out);
        if alone {
            exit = after;
        } else if !background && index + 1 == pipeline.commands.len() && after != *entry {
            // zsh runs a pipeline's last stage in this shell.
            exit = Base::Unknown;
        }
    }
    // A heredoc a Windows shell reads (`pwsh -Command - <<'EOF'`, or piped to
    // one) is its script, so it stays in the Windows reading.
    if pipeline.commands.iter().any(runs_windows_shell) {
        out.heredocs.truncate(heredocs);
    }
    exit
}

/// The shell script a simple command hands on, as the facts' wrapper
/// resolver finds it (`sh -c`, `bash -lc`, `sudo bash -c`, `eval`, `su -c`),
/// read as its words' values (quotes removed, expansions as written: a
/// double-quoted `"… > $HOME/…"` reads as the same text written directly
/// does; `sudo -i`'s words escaped as sudo escapes them), and the folder it
/// starts in from `base`: unknown for a `trap` handler, which runs later;
/// each carrier in order after that, a login ([`login_carrier`],
/// [`trailing_login`]) starting in the target account's home and an `env -C`
/// moving from wherever the chain is. `None` when the command runs no script.
fn nested_script(simple: &FactsSimple, base: &Base) -> Option<(String, Base)> {
    let words: Vec<&FactsWord> = simple.program.iter().chain(&simple.args).collect();
    let mut views: Vec<WordView> = words.iter().map(|word| WordView::from(*word)).collect();
    let mut resolution = crate::command_facts::wrappers::resolve(&views);
    // The resolver stops at a word whose runtime value it can't know. When
    // that word is the script itself (`bash -c "cd $C && …"`), its value is
    // still the script as written: read that, never another word.
    if let Payload::Incomplete { at, .. } = resolution.payload
        && words.get(at).is_some_and(|word| !word.literal)
    {
        views[at].literal = true;
        let retry = crate::command_facts::wrappers::resolve(&views);
        if matches!(retry.payload, Payload::CommandString { index, .. } if index == at) {
            resolution = retry;
        }
    }
    let Payload::CommandString {
        index,
        joined,
        context,
    } = resolution.payload
    else {
        return None;
    };
    let parts = if joined {
        words.get(index..)?
    } else {
        std::slice::from_ref(words.get(index)?)
    };
    if parts.is_empty() {
        return None;
    }
    // `sudo -i` and `sudo -s` escape each word for the login shell's `-c`
    // (round 6 item 2): `bash -c 'echo x > f'` stays one script there.
    let sudo_joined = joined
        && resolution
            .hops
            .last()
            .is_some_and(|hop| hop.wrapper == "sudo");
    let script = parts
        .iter()
        .map(|word| {
            if sudo_joined {
                sudo_quoted(&word.value)
            } else {
                word.value.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ");
    if matches!(&context, ExecContext::ArgumentCommand(wrapper) if wrapper == "trap") {
        return Some((script, Base::Unknown));
    }
    // Each carrier in order (round 6 item 2): a login starts in the target
    // account's home; a literal `env -C` or `sudo -D` folder moves from
    // wherever the chain is; any other carrier the facts walker knows to start
    // its child elsewhere (`chroot`, `systemd-run`, `pkexec`, `unshare -w`,
    // …) starts it in a folder this can't know (review #24455).
    let mut starts_in = base.clone();
    for (at, hop) in resolution.hops.iter().enumerate() {
        let end = resolution.hops.get(at + 1).map_or(index, |next| next.index);
        let options = words.get(hop.index + 1..end).unwrap_or_default();
        let values: Vec<String> = options.iter().map(|word| word.value.clone()).collect();
        if login_carrier(hop.wrapper, options) {
            starts_in = Base::Unknown;
        } else if let Some(dir) = carrier_chdir(hop.wrapper, &values) {
            starts_in = if literal_word(dir) {
                folder_join(&starts_in, dir)
            } else {
                Base::Unknown
            };
        } else if crate::command_facts::sets_child_folder(hop.wrapper, options) {
            starts_in = Base::Unknown;
        }
    }
    if !joined
        && resolution.hops.last().is_some_and(|hop| {
            trailing_login(hop.wrapper, words.get(index + 1..).unwrap_or_default())
        })
    {
        starts_in = Base::Unknown;
    }
    Some((script, starts_in))
}

/// A word as `sudo -i` and `sudo -s` hand it to the shell's `-c`: every
/// character but an ASCII letter or digit, `_`, `-` and `$` escaped with a
/// backslash, as sudo's argument parser does.
fn sudo_quoted(value: &str) -> String {
    let mut quoted = String::with_capacity(value.len() * 2);
    for character in value.chars() {
        if !(character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '$')) {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted
}

/// Round 6 item 3: `su` and `runuser` read options after `-c <script>` too,
/// up to their first operand (util-linux stops at the first non-option), so
/// `su -c '<script>' -l` is a login, as is a bare `-` in the operand's place;
/// after the user (`su -c '<script>' u -l`) the word is the shell's argument.
fn trailing_login(wrapper: &str, after: &[&FactsWord]) -> bool {
    if !matches!(wrapper, "su" | "runuser") {
        return false;
    }
    let mut words = after.iter();
    while let Some(word) = words.next() {
        match word.value.as_str() {
            // After `--` no option is read; only a bare `-` right there is
            // a login (review #24455).
            "--" => return words.next().is_some_and(|next| next.value == "-"),
            // A bare `-` is `login_carrier`'s, below.
            value if !value.starts_with('-') => return false,
            // Options that take the next word.
            "-c"
            | "--command"
            | "--session-command"
            | "-s"
            | "--shell"
            | "-g"
            | "--group"
            | "-G"
            | "--supp-group"
            | "-u"
            | "--user"
            | "-w"
            | "--whitelist-environment" => {
                words.next();
            }
            _ if login_carrier(wrapper, std::slice::from_ref(word)) => return true,
            _ => {}
        }
    }
    false
}

/// Whether a carrier's options start a login shell, which begins in the
/// target account's home rather than the command's folder: `sudo -i` or
/// `--login`, and `su`, `runuser` or `sg` with `-`, `-l` or `--login`
/// (attached in a cluster too: `-iu`, `-lc`).
fn login_carrier(wrapper: &str, options: &[&FactsWord]) -> bool {
    let letter = match wrapper {
        "sudo" => 'i',
        "su" | "runuser" | "sg" => 'l',
        _ => return false,
    };
    options.iter().any(|word| {
        let value = word.value.as_str();
        value == "--login"
            || (letter == 'l' && value == "-")
            || value
                .strip_prefix('-')
                .is_some_and(|cluster| !cluster.starts_with('-') && cluster.contains(letter))
    })
}

/// A stage whose program is `powershell`, `pwsh` or `cmd`.
fn runs_windows_shell(command: &FactsCommand) -> bool {
    let FactsCommand::Simple(simple) = command else {
        return false;
    };
    simple.program.as_ref().is_some_and(|program| {
        let name = program.value.to_ascii_lowercase();
        matches!(windows_verb(&name), "powershell" | "pwsh" | "cmd")
    })
}

/// Whether a pipeline stage names a copy (either reading, or a glob that
/// could match one), its relative words read in the stage's folder.
fn command_names_copy(command: &FactsCommand, base: &Base) -> bool {
    let names = |word: &FactsWord| {
        resolve(&word.value, base).is_some_and(|path| {
            is_install_copy(&path) || collapsed_in_copy(&path) || glob_may_be_copy(&path)
        })
    };
    base_in_copy(base)
        || match command {
            FactsCommand::Simple(simple) => simple.program.iter().chain(&simple.args).any(names),
            FactsCommand::Compound(compound) => compound.words.iter().any(names),
        }
}

/// An `xargs` or `parallel` stage whose command is not a read: it runs the
/// items a stage before it printed (`find <copy> | xargs rm`).
fn runs_items_through_a_writer(command: &FactsCommand) -> bool {
    let FactsCommand::Simple(simple) = command else {
        return false;
    };
    if !simple
        .program
        .as_ref()
        .is_some_and(|program| matches!(program_name(program).as_str(), "xargs" | "parallel"))
    {
        return false;
    }
    // Its command: the first word that is not an option or an option's value.
    let mut words = simple.args.iter();
    let command = loop {
        let Some(word) = words.next() else {
            break None;
        };
        match word.value.as_str() {
            // GNU's `-i`, `-l` and `-e` take an attached value only (`-l1`),
            // never the next word (review #23901).
            "-I" | "-n" | "-P" | "-L" | "-d" | "-E" | "-s" | "-a" | "-j" | "--jobs"
            | "--max-args" | "--max-procs" | "--delimiter" | "--arg-file" => {
                words.next();
            }
            value if value.starts_with('-') => {}
            _ => break Some(word),
        }
    };
    // With no command, `xargs` runs `echo`.
    command.is_some_and(|word| !XARGS_READS.contains(&program_name(word).as_str()))
}

fn walk_bodies(bodies: &[FactsList], start: Base, out: &mut ShellFolders) -> Base {
    bodies
        .iter()
        .fold(start, |base, body| walk_list(body, base, out))
}

fn walk_command(command: &FactsCommand, base: &Base, out: &mut ShellFolders) -> Base {
    out.visits += 1;
    if out.visits > WALK_LIMIT {
        return Base::Unknown;
    }
    let compound = match command {
        FactsCommand::Simple(simple) => return walk_simple(simple, base, out),
        FactsCommand::Compound(compound) => compound,
    };
    record_redirects(&compound.redirections, base, out);
    for word in &compound.words {
        walk_expansions(word, base, out);
    }
    match compound.shape {
        CompoundKind::Subshell | CompoundKind::Coproc => {
            walk_bodies(&compound.bodies, base.clone(), out);
            base.clone()
        }
        CompoundKind::Brace => walk_bodies(&compound.bodies, base.clone(), out),
        CompoundKind::FunctionDef => {
            // The body runs when it is called, from a folder this can't know.
            walk_bodies(&compound.bodies, Base::Unknown, out);
            let probe = Base::Known("\u{0}".into());
            let mut probing = ShellFolders {
                visits: out.visits,
                ..ShellFolders::default()
            };
            let moved = walk_bodies(&compound.bodies, probe.clone(), &mut probing) != probe;
            out.visits = probing.visits;
            if moved { Base::Unknown } else { base.clone() }
        }
        shape => {
            if walk_bodies(&compound.bodies, base.clone(), out) == *base {
                return base.clone();
            }
            // A loop's later passes start where the last one left off.
            if matches!(
                shape,
                CompoundKind::While
                    | CompoundKind::Until
                    | CompoundKind::For
                    | CompoundKind::Select
            ) {
                walk_bodies(&compound.bodies, Base::Unknown, out);
            }
            Base::Unknown
        }
    }
}

fn walk_simple(simple: &FactsSimple, base: &Base, out: &mut ShellFolders) -> Base {
    record_redirects(&simple.redirections, base, out);
    for word in simple.program.iter().chain(&simple.args).chain(
        simple
            .assignments
            .iter()
            .map(|assignment| &assignment.value),
    ) {
        walk_expansions(word, base, out);
    }
    let mut words = simple.program.iter().chain(&simple.args);
    let mut program = words.next();
    // `builtin cd` and `command cd` are `cd`.
    while program.is_some_and(|word| matches!(program_name(word).as_str(), "builtin" | "command")) {
        program = words.next();
    }
    let args: Vec<&FactsWord> = words.collect();
    let Some(program) = program else {
        out.commands.push((simple.span, base.clone(), false));
        return base.clone();
    };
    let name = program_name(program);
    let values: Vec<String> = args.iter().map(|word| word.value.clone()).collect();
    let chdir = (name == "env").then(|| env_chdir(&values)).flatten();
    let runs_in = match chdir {
        Some(dir) if literal_word(dir) => folder_join(base, dir),
        Some(_) => Base::Unknown,
        None => base.clone(),
    };
    if let Some((script, starts_in)) = nested_script(simple, base) {
        out.scripts.push((script, starts_in));
    }
    out.commands.push((simple.span, runs_in, chdir.is_some()));
    let given = |word: &FactsWord| word.literal || word.home_tilde;
    match name.as_str() {
        "cd" | "chdir" | "pushd" | "set-location" | "sl" | "push-location" => {
            match folder_operand(&args) {
                None if matches!(name.as_str(), "cd" | "chdir") => folder_join(base, "~"),
                None if matches!(name.as_str(), "set-location" | "sl") => base.clone(),
                Some(word) if given(word) && word.value != "-" && !word.value.starts_with('+') => {
                    folder_join(base, &word.value)
                }
                _ => Base::Unknown,
            }
        }
        "popd" | "pop-location" | "eval" | "source" | "." => Base::Unknown,
        _ if !given(program) => Base::Unknown,
        _ => base.clone(),
    }
}

/// The lower-cased name of a program word: its last path part, with
/// PowerShell's module qualifier dropped (its backslash eaten when unquoted).
fn program_name(word: &FactsWord) -> String {
    let lower = word.value.to_ascii_lowercase();
    let name = lower.rsplit(['/', '\\']).next().unwrap_or(&lower);
    name.strip_prefix("microsoft.powershell.management")
        .unwrap_or(name)
        .to_string()
}

/// The folder a `cd`-like command names: its first operand, or the value of
/// PowerShell's `-Path`/`-LiteralPath`.
fn folder_operand<'a>(args: &[&'a FactsWord]) -> Option<&'a FactsWord> {
    let mut words = args.iter();
    while let Some(word) = words.next() {
        let lower = word.value.to_ascii_lowercase();
        if matches!(lower.as_str(), "--" | "-path" | "-literalpath" | "-lp") {
            return words.next().copied();
        }
        if !(lower.starts_with('-') && lower.len() > 1) {
            return Some(word);
        }
    }
    None
}

fn record_redirects(redirections: &[FactsRedirection], base: &Base, out: &mut ShellFolders) {
    for redirection in redirections {
        if let Some(heredoc) = &redirection.heredoc {
            out.heredocs.push(heredoc.body_span);
        }
        if redirection.heredoc.is_none()
            && redirect_effect(redirection.kind, &redirection.target.value).is_some()
        {
            out.redirects.push((
                redirection.target.value.clone(),
                redirection.target.literal && redirection.target.expansions.is_empty(),
                base.clone(),
            ));
        }
        walk_expansions(&redirection.target, base, out);
    }
}

/// A word's command substitutions run in subshells from `base`.
fn walk_expansions(word: &FactsWord, base: &Base, out: &mut ShellFolders) {
    for expansion in &word.expansions {
        walk_list(&expansion.body, base.clone(), out);
    }
}

/// The folder an execution runs in: its simple command's from the syntax,
/// else the facts' own (a nested shell, or a move only the facts follow). A
/// wrapper that starts it elsewhere (`sudo -D`, `chroot`) other than a
/// followed `env -C` leaves it unknown.
fn execution_base(execution: &Execution, folders: &ShellFolders, start: &Base) -> Base {
    let tracked = execution.root_span.as_ref().and_then(|span| {
        folders
            .commands
            .iter()
            .filter(|(command, _, _)| command.start <= span.start && span.start < command.end)
            .min_by_key(|(command, _, _)| command.end - command.start)
    });
    match tracked {
        Some((_, base, chdir)) if *base != Base::Unknown => {
            if execution.starts_elsewhere && !chdir {
                Base::Unknown
            } else {
                base.clone()
            }
        }
        _ if execution.starts_elsewhere => Base::Unknown,
        _ => match &execution.cd_base {
            CdBase::Start => start.clone(),
            CdBase::Proved(dir) | CdBase::Assumed(dir) | CdBase::AssumedAfterChanges(dir) => {
                folder_join(start, dir)
            }
            _ => Base::Unknown,
        },
    }
}

/// The words an execution writes: its file effects' targets (and a copy's or
/// move's destination word, read as a folder too), and the operands of a mode
/// or owner change.
fn write_words(execution: &Execution) -> Vec<String> {
    let mut words: Vec<String> = execution_effects(execution)
        .into_iter()
        .flat_map(|target| std::iter::once(target.path).chain(target.destination))
        .collect();
    if is_mode_program(execution) {
        words.extend(
            execution
                .argv
                .iter()
                .filter(|word| !word.starts_with('-'))
                .cloned(),
        );
    }
    words
}

/// Every write a shell command proves, each read in its own folder: the
/// redirections, the facts' own redirect targets that need no folder (a
/// literal assignment's value, a nested shell's), and each execution's
/// file effects and mode operands.
fn shell_writes(facts: &CommandFacts, folders: &ShellFolders, start: &Base) -> bool {
    let in_copy =
        |word: &str, base: &Base| resolve(word, base).is_some_and(|path| hard_in_copy(&path));
    folders
        .redirects
        .iter()
        .any(|(target, _, base)| in_copy(target, base))
        || facts
            .derived
            .redirect_targets
            .iter()
            .filter(|redirect| redirect_effect(redirect.kind, &redirect.target).is_some())
            .any(|redirect| folder_independent(&redirect.target) && hard_in_copy(&redirect.target))
        || facts
            .executions
            .iter()
            .filter(|execution| execution.local)
            .any(|execution| {
                let base = execution_base(execution, folders, start);
                write_words(execution)
                    .iter()
                    .any(|word| in_copy(word, &base))
            })
}

fn is_mode_program(execution: &Execution) -> bool {
    MODE_PROGRAMS.contains(&execution.program.normalized.as_str())
}

/// The folder `env -C DIR` / `env --chdir=DIR` runs its program in.
fn env_chdir(argv: &[String]) -> Option<&str> {
    chdir_option(argv, "-C")
}

/// The folder a carrier names for its child (review #24455): `env -C DIR`
/// and `sudo -D DIR`, each also as `--chdir DIR`, `--chdir=DIR` and with
/// the folder attached to the short option.
fn carrier_chdir<'a>(wrapper: &str, argv: &'a [String]) -> Option<&'a str> {
    match wrapper {
        "env" => chdir_option(argv, "-C"),
        "sudo" => chdir_option(argv, "-D"),
        _ => None,
    }
}

fn chdir_option<'a>(argv: &'a [String], short: &str) -> Option<&'a str> {
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if word == short || word == "--chdir" {
            return words.next().map(String::as_str);
        }
        if let Some(dir) = word.strip_prefix("--chdir=") {
            return Some(dir);
        }
        if let Some(dir) = word.strip_prefix(short).filter(|dir| !dir.is_empty()) {
            return Some(dir);
        }
    }
    None
}

/// The judge tier's shell reading beyond the hard tier's: a write target
/// only the collapsed `..` reading or a glob puts in a copy; one whose value
/// the facts can't give (a variable or substitution) that is tied to a copy
/// or written in a folder in one; a relative one in a folder this can't know,
/// in a command naming a copy; a folder writer given a copy; and a command
/// the facts could not follow that names a copy and writes.
fn shell_judged(facts: &CommandFacts, folders: &ShellFolders, start: &Base, text: &str) -> bool {
    let names_copy = text_names_copy(text, false);
    let judged = |word: &str, literal: bool, base: &Base| match resolve(word, base) {
        Some(path) => {
            collapsed_in_copy(&path)
                || glob_may_be_copy(&path)
                || (!literal && (tied_to_copy(word, text) || base_in_copy(base)))
        }
        None => names_copy || (!literal && tied_to_copy(word, text)),
    };
    let redirect_judged = folders
        .redirects
        .iter()
        .any(|(target, literal, base)| judged(target, *literal, base));
    let execution_judged = facts
        .executions
        .iter()
        .filter(|execution| execution.local)
        .any(|execution| {
            let base = execution_base(execution, folders, start);
            write_words(execution)
                .iter()
                .any(|word| judged(word, literal_word(word), &base))
                || (is_folder_writer(execution)
                    && execution.argv.iter().any(|word| {
                        is_install_copy(word)
                            || collapsed_in_copy(word)
                            || glob_may_be_copy(word)
                            // A folder named from a copy's parent; from inside a
                            // copy every word would be one.
                            || (!base_in_copy(&base)
                                && resolve(word, &base).is_some_and(|path| {
                                    is_install_copy(&path) || collapsed_in_copy(&path)
                                }))
                    }))
                // Its own folder argument, read where it runs, a copy
                // included (round 6 item 1).
                || folder_arguments(execution)
                    .into_iter()
                    .any(|dir| judged(dir, literal_word(dir), &base))
        });
    // Facts that could not follow part of a command naming a copy path, when
    // the text also holds a write: the unread part may write into it.
    let incomplete_judged = (!matches!(facts.completeness, Completeness::Complete)
        || folders.visits > WALK_LIMIT)
        && names_copy
        && SHELL_WRITE_TOKENS.iter().any(|token| text.contains(token));
    redirect_judged || execution_judged || incomplete_judged || folders.piped_copy
}

/// `text` with each heredoc body blanked (spaces, line ends kept), so a
/// Windows reading of a POSIX-named tool's text sees no statement in data a
/// program is handed (an uninstall note written to `/tmp`: review #23802 item
/// 1).
fn outside_heredocs(text: &str, heredocs: &[Span]) -> String {
    let mut bytes = text.as_bytes().to_vec();
    for span in heredocs {
        if let Some(body) = bytes.get_mut(span.start..span.end) {
            body.iter_mut()
                .filter(|byte| !matches!(**byte, b'\n' | b'\r'))
                .for_each(|byte| *byte = b' ');
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// A POSIX-named tool's Windows statements: its text outside heredoc bodies,
/// and each `powershell`/`pwsh -Command` or `cmd /c` it runs, from the facts'
/// argv (unquoted by the POSIX parse, so a joined argv's `'\''` runs stay
/// whole), read in the folder that runs it.
fn posix_windows_statements(
    text: &str,
    facts: &CommandFacts,
    folders: &ShellFolders,
    start: &Base,
) -> Vec<WindowsStatement> {
    let mut statements = windows_reading(&outside_heredocs(text, &folders.heredocs), start);
    for execution in &facts.executions {
        let args: Vec<String> = execution
            .argv
            .iter()
            .map(|word| word.to_ascii_lowercase())
            .collect();
        if let Some(inner) = nested_shell_text(windows_verb(&execution.program.normalized), &args) {
            let base = execution_base(execution, folders, start);
            read_windows_statements(&inner, &base, NESTED_SHELLS - 1, true, &mut statements);
        }
    }
    statements
}

/// A POSIX shell command's text outside its heredoc bodies, for the
/// config-writer launch's Windows reading.
pub(super) fn posix_text_outside_heredocs(text: &str) -> String {
    outside_heredocs(text, &shell_folders(text, &Base::Unknown).heredocs)
}

/// Whether a target word whose value expands is tied to a copy: its own text
/// names a copy path, or a variable it uses is assigned (`NAME=…`, or
/// PowerShell's `$NAME = …`) or looped over (`for NAME in …`) in this command
/// from text naming a copy path.
fn tied_to_copy(word: &str, text: &str) -> bool {
    text_names_copy(word, false)
        || variable_names(word).iter().any(|name| {
            bindings(name, text)
                .iter()
                .any(|value| text_names_copy(value, false))
        })
}

/// The variable names a word expands: `$NAME` and `${NAME…}`.
fn variable_names(word: &str) -> Vec<&str> {
    let mut names = Vec::new();
    let mut rest = word;
    while let Some(at) = rest.find('$') {
        let after = &rest[at + 1..];
        let after = after.strip_prefix('{').unwrap_or(after);
        let end = after
            .find(|ch: char| !(ch.is_ascii_alphanumeric() || ch == '_'))
            .unwrap_or(after.len());
        if end > 0 {
            names.push(&after[..end]);
        }
        rest = &after[end..];
    }
    names
}

/// The text each binding of `name` in `text` takes its value from: after
/// `NAME=` (PowerShell's `$NAME = `, or `for NAME in`), up to the end of that
/// command at bracket depth zero (`;`, `&`, `|`, a line end, or `do`).
fn bindings<'a>(name: &str, text: &'a str) -> Vec<&'a str> {
    let mut values = Vec::new();
    for (at, _) in text.match_indices(name) {
        let before = text[..at].chars().next_back();
        if before.is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '{') {
            continue;
        }
        let after = &text[at + name.len()..];
        let value = if before == Some('$') {
            match after.trim_start().strip_prefix('=') {
                Some(value) if !value.starts_with('=') => value,
                _ => continue,
            }
        } else if let Some(value) = after.strip_prefix('=') {
            value
        } else if text[..at].trim_end().ends_with("for") {
            match after.trim_start().strip_prefix("in") {
                Some(value) => value,
                None => continue,
            }
        } else {
            continue;
        };
        let mut depth = 0usize;
        let mut end = value.len();
        for (index, ch) in value.char_indices() {
            match ch {
                '(' | '{' => depth += 1,
                ')' | '}' => depth = depth.saturating_sub(1),
                ';' | '&' | '|' | '\n' if depth == 0 => {
                    end = index;
                    break;
                }
                _ => {}
            }
            if depth == 0 && value[index..].starts_with(" do ") {
                end = index;
                break;
            }
        }
        values.push(&value[..end]);
    }
    values
}

/// The folders a folder writer is told to write in (round 6 item 1): `tar
/// -C DIR` (`-CDIR`, `--directory DIR`, `--directory=DIR`) and `unzip -d
/// DIR` (`-dDIR`).
fn folder_arguments(execution: &Execution) -> Vec<&str> {
    let (short, long) = match execution.program.normalized.as_str() {
        "tar" | "bsdtar" | "gtar" => ("-C", Some("--directory")),
        "unzip" => ("-d", None),
        _ => return Vec::new(),
    };
    let mut folders = Vec::new();
    let mut words = execution.argv.iter();
    while let Some(word) = words.next() {
        if word == short || long.is_some_and(|long| word == long) {
            folders.extend(words.next().map(String::as_str));
        } else if let Some(dir) = long
            .and_then(|long| word.strip_prefix(long))
            .and_then(|rest| rest.strip_prefix('='))
        {
            folders.push(dir);
        } else if let Some(dir) = word.strip_prefix(short).filter(|dir| !dir.is_empty()) {
            folders.push(dir);
        }
    }
    folders
}

fn is_folder_writer(execution: &Execution) -> bool {
    let program = execution.program.normalized.as_str();
    if program == "find" {
        return execution
            .argv
            .iter()
            .any(|word| FIND_ACTIONS.contains(&word.as_str()));
    }
    if matches!(program, "pwsh" | "powershell") {
        let args: Vec<String> = execution
            .argv
            .iter()
            .map(|word| word.to_ascii_lowercase())
            .collect();
        if nested_shell_text(program, &args).is_some() {
            return false;
        }
    }
    FOLDER_WRITERS.contains(&program) || program.starts_with("python3.")
}

/// A word the facts give exactly: no variable or command substitution left in it.
fn literal_word(word: &str) -> bool {
    !word.contains('$') && !word.contains('`')
}

/// One PowerShell or cmd statement as [`windows_reading`] gives it.
struct WindowsStatement {
    words: Vec<String>,
    /// The folder it runs in.
    base: Base,
    /// A `|` feeds it from an earlier stage of its chain that names a copy
    /// (or runs in one): `Get-ChildItem <copy> | Remove-Item` (review #23802
    /// item 3). A chain runs through `{…}` and `(…)` and ends at a `;`, line
    /// end or `&` outside them.
    fed: bool,
    /// Inside a nested `powershell -Command` or `cmd /c`: Windows text for
    /// certain, so read in full even in a POSIX-named tool.
    nested: bool,
}

/// A PowerShell or cmd command's statements, each with the folder it runs in
/// (the call's, moved by a `cd`, `chdir`, `Set-Location` or `Push-Location`
/// with a literal folder before it; `Pop-Location` and `popd` lose it) and
/// whether a copy feeds it through a pipe. A nested `powershell`/`pwsh`
/// `-Command` or `cmd /c` is read too, its statements after its own, in the
/// folder it starts in (review #23841: Codex on Windows sends
/// `["powershell.exe", "-Command", "…"]`).
fn windows_reading(text: &str, start: &Base) -> Vec<WindowsStatement> {
    let mut out = Vec::new();
    read_windows_statements(text, start, NESTED_SHELLS, false, &mut out);
    out
}

/// How many nested `powershell -Command` or `cmd /c` levels are read.
const NESTED_SHELLS: usize = 3;

fn read_windows_statements(
    text: &str,
    start: &Base,
    nesting: usize,
    nested: bool,
    out: &mut Vec<WindowsStatement>,
) {
    let mut base = start.clone();
    let mut depth = 0usize;
    let mut copy_seen = false;
    let mut fed = false;
    for (words, separators) in windows_statements(text) {
        // A run of separators holding a `|` is a pipe link, line ends and
        // all (`… |` then `Remove-Item` on the next line, or the leading-`|`
        // form).
        let piped = separators.contains('|');
        for separator in separators.chars() {
            match separator {
                '{' | '(' => depth += 1,
                '}' | ')' => depth = depth.saturating_sub(1),
                '|' => {}
                '\n' | '\r' if piped => {}
                _ if depth == 0 => {
                    copy_seen = false;
                    fed = false;
                }
                _ => {}
            }
        }
        if piped {
            fed |= copy_seen;
        }
        let here = base.clone();
        let verb = words.first().map(|word| windows_verb(word).to_string());
        match verb.as_deref() {
            Some("cd" | "chdir" | "set-location" | "sl" | "push-location" | "pushd") => {
                let operands = windows_operands(&words[1..]);
                if let Some(dir) = operands.paths.first().or(operands.positional.first()) {
                    base = if literal_word(dir) {
                        folder_join(&base, dir)
                    } else {
                        Base::Unknown
                    };
                }
            }
            Some("pop-location" | "popd") => base = Base::Unknown,
            _ => {}
        }
        copy_seen |= base_in_copy(&here) || words.iter().any(|word| names_copy_path(word));
        let inner = verb
            .as_deref()
            .and_then(|verb| nested_shell_text(verb, &words[1..]));
        out.push(WindowsStatement {
            words,
            base: here.clone(),
            fed,
            nested,
        });
        if let Some(inner) = inner
            && nesting > 0
        {
            read_windows_statements(&inner, &here, nesting - 1, true, out);
        }
    }
}

/// The command text a nested shell runs: `powershell`/`pwsh` with
/// `-Command` (any prefix, `-c` included) or, for `powershell`, its first
/// positional word past its options and their values (review #23901), then
/// the words after it joined; `cmd` with `/c` or `/k`,
/// then the rest. `-EncodedCommand` is not decoded (a stated limit).
fn nested_shell_text(verb: &str, args: &[String]) -> Option<String> {
    let rest = match verb {
        "powershell" | "pwsh" => {
            let at = args.iter().position(|word| {
                word.strip_prefix('-')
                    .is_some_and(|name| !name.is_empty() && "command".starts_with(name))
            });
            match at {
                Some(at) => &args[at + 1..],
                None if verb == "powershell" => {
                    let mut at = 0;
                    while let Some(name) = args.get(at)?.strip_prefix('-') {
                        at += if powershell_option_takes_a_value(name) {
                            2
                        } else {
                            1
                        };
                    }
                    &args[at..]
                }
                None => return None,
            }
        }
        "cmd" => {
            let at = args
                .iter()
                .position(|word| matches!(word.as_str(), "/c" | "/k"))?;
            &args[at + 1..]
        }
        _ => return None,
    };
    (!rest.is_empty()).then(|| rest.join(" "))
}

/// A `powershell` option that takes the next word as its value, by any
/// prefix of its name as PowerShell reads them (`-ex`, `-ExecutionPolicy`),
/// or `-ep`.
fn powershell_option_takes_a_value(name: &str) -> bool {
    const VALUED: &[&str] = &[
        "executionpolicy",
        "windowstyle",
        "inputformat",
        "outputformat",
        "version",
        "psconsolefile",
        "configurationname",
        "settingsfile",
        "workingdirectory",
        "custompipename",
    ];
    name == "ep" || (!name.is_empty() && VALUED.iter().any(|option| option.starts_with(name)))
}

/// A word that is a copy path (either reading, or a glob that could match
/// one), not prose.
fn names_copy_path(word: &str) -> bool {
    !prose(word) && (is_install_copy(word) || collapsed_in_copy(word) || glob_may_be_copy(word))
}

/// A PowerShell or cmd command split into statements at line ends, `;`, `|`,
/// `&` and the brackets of blocks and groups, outside quotes; each statement
/// as lower-cased words with their quotes removed, with the separators that
/// came before it. A `$(…)` stays inside its word, quoted or not.
fn windows_statements(text: &str) -> Vec<(Vec<String>, String)> {
    fn end_word(word: &mut String, in_word: &mut bool, words: &mut Vec<String>) {
        if *in_word {
            words.push(std::mem::take(word).to_ascii_lowercase());
            *in_word = false;
        }
    }
    fn subexpression(chars: &mut std::iter::Peekable<std::str::Chars<'_>>, word: &mut String) {
        let mut depth = 0usize;
        for ch in chars.by_ref() {
            word.push(ch);
            match ch {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }
    let mut statements = Vec::new();
    let mut words = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let mut separators = String::new();
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\'' => {
                in_word = true;
                while let Some(inner) = chars.next() {
                    if inner != '\'' {
                        word.push(inner);
                    } else if chars.peek() == Some(&'\'') {
                        chars.next();
                        word.push('\'');
                    } else {
                        break;
                    }
                }
            }
            '"' => {
                in_word = true;
                while let Some(inner) = chars.next() {
                    match inner {
                        '"' => break,
                        '`' => word.extend(chars.next()),
                        '$' if chars.peek() == Some(&'(') => {
                            word.push('$');
                            subexpression(&mut chars, &mut word);
                        }
                        _ => word.push(inner),
                    }
                }
            }
            '`' => {
                in_word = true;
                word.extend(chars.next());
            }
            '$' if chars.peek() == Some(&'(') => {
                in_word = true;
                word.push('$');
                subexpression(&mut chars, &mut word);
            }
            '\n' | '\r' | ';' | '|' | '&' | '{' | '}' | '(' | ')' => {
                end_word(&mut word, &mut in_word, &mut words);
                if !words.is_empty() {
                    statements.push((std::mem::take(&mut words), std::mem::take(&mut separators)));
                }
                separators.push(ch);
            }
            ch if ch.is_whitespace() => end_word(&mut word, &mut in_word, &mut words),
            ch => {
                in_word = true;
                word.push(ch);
            }
        }
    }
    end_word(&mut word, &mut in_word, &mut words);
    if !words.is_empty() {
        statements.push((words, separators));
    }
    statements
}

/// A statement's verb: its last path part, without `.exe` or PowerShell's
/// module qualifier.
fn windows_verb(word: &str) -> &str {
    let verb = word.rsplit(['/', '\\']).next().unwrap_or(word);
    let verb = verb
        .strip_prefix("microsoft.powershell.management")
        .unwrap_or(verb);
    verb.strip_suffix(".exe").unwrap_or(verb)
}

/// The Windows verbs read in a POSIX-named tool's text too (review #23730 item
/// 4): the cmdlets (a hyphenated name no POSIX program in these lists has)
/// and the aliases and cmd verbs that are no POSIX program's name. `rm`,
/// `mv`, `cp`, `mkdir` and `tee` keep their POSIX reading there.
fn posix_safe(verb: &str) -> bool {
    verb.contains('-') || WINDOWS_ONLY_VERBS.contains(&verb)
}

/// A statement's arguments: the values of PowerShell's path parameters and
/// of its destination parameters (any prefix of the name, as PowerShell
/// accepts, or `-Name:value`), and the positional words. A parameter
/// that is not a known switch takes the next word as its value. cmd's
/// `/x` options are skipped.
#[derive(Default)]
struct Operands<'a> {
    paths: Vec<&'a str>,
    destinations: Vec<&'a str>,
    positional: Vec<&'a str>,
}

fn windows_operands(args: &[String]) -> Operands<'_> {
    let mut operands = Operands::default();
    let mut index = 0;
    while let Some(word) = args.get(index) {
        index += 1;
        let Some(parameter) = word
            .strip_prefix('-')
            .filter(|name| name.starts_with(|ch: char| ch.is_ascii_alphabetic()))
        else {
            if !windows_option(word) {
                operands.positional.push(word);
            }
            continue;
        };
        let (name, inline) = match parameter.split_once(':') {
            Some((name, value)) => (name, Some(value)),
            None => (parameter, None),
        };
        let list = if WINDOWS_PATH_PARAMETERS
            .iter()
            .any(|known| known.starts_with(name))
        {
            Some(&mut operands.paths)
        } else if WINDOWS_DESTINATION_PARAMETERS
            .iter()
            .any(|known| known.starts_with(name))
        {
            Some(&mut operands.destinations)
        } else {
            None
        };
        match (list, inline) {
            (Some(list), Some(value)) if !value.is_empty() => list.push(value),
            (Some(list), _) => {
                if let Some(value) = args.get(index) {
                    list.push(value);
                    index += 1;
                }
            }
            (None, Some(_)) => {}
            (None, None) => {
                let switch =
                    name.len() >= 2 && WINDOWS_SWITCHES.iter().any(|known| known.starts_with(name));
                if !switch {
                    index += 1;
                }
            }
        }
    }
    operands
}

/// cmd's options: `/` and a short name (`/q`, `/e`, `/mir`, `/f:x`).
fn windows_option(word: &str) -> bool {
    word.starts_with('/')
        && word[1..].split(':').next().is_some_and(|name| {
            !name.is_empty() && name.len() <= 4 && name.bytes().all(|b| b.is_ascii_alphabetic())
        })
}

/// What a PowerShell or cmd verb does to the paths it is given.
enum WindowsVerb<'a> {
    /// It writes, deletes, moves or changes the access of these targets.
    Writes(Vec<&'a str>),
    /// It only reads (or moves the folder, or only displays access).
    Reads,
    /// A verb this module doesn't know.
    Unknown,
}

/// The targets of a statement's verb: a content or item verb's path (its
/// path parameter, else its first positional word), every path of a delete
/// or folder verb, both ends of a move, a copy's destination, and an access
/// change's file. Lists split at `,`.
fn windows_targets<'a>(verb: &str, args: &'a [String]) -> WindowsVerb<'a> {
    let operands = windows_operands(args);
    let targets: Vec<&str> = if WINDOWS_CONTENT_VERBS.contains(&verb) {
        if operands.paths.is_empty() {
            operands.positional.into_iter().take(1).collect()
        } else {
            operands.paths
        }
    } else if WINDOWS_REMOVE_VERBS.contains(&verb) {
        operands
            .paths
            .into_iter()
            .chain(operands.positional)
            .collect()
    } else if WINDOWS_MOVE_VERBS.contains(&verb) {
        operands
            .paths
            .into_iter()
            .chain(operands.destinations)
            .chain(operands.positional.into_iter().take(2))
            .collect()
    } else if WINDOWS_COPY_VERBS.contains(&verb) {
        windows_copy_destination(verb, operands)
    } else {
        match verb {
            "icacls" if args.iter().any(|word| icacls_change(word)) => args
                .iter()
                .find(|word| !word.starts_with('/'))
                .map(String::as_str)
                .into_iter()
                .collect(),
            "attrib" if args.iter().any(|word| attrib_change(word)) => args
                .iter()
                .filter(|word| !word.starts_with(['+', '-', '/']))
                .map(String::as_str)
                .collect(),
            "takeown" => args
                .iter()
                .skip_while(|word| word.as_str() != "/f")
                .nth(1)
                .map(String::as_str)
                .into_iter()
                .collect(),
            "icacls" | "attrib" => return WindowsVerb::Reads,
            _ if WINDOWS_READ_VERBS.contains(&verb) => return WindowsVerb::Reads,
            _ => return WindowsVerb::Unknown,
        }
    };
    WindowsVerb::Writes(
        targets
            .into_iter()
            .flat_map(|target| target.split(','))
            .filter(|target| !target.is_empty())
            .collect(),
    )
}

/// A copy verb's destination: its destination parameter's value, robocopy's
/// second positional word, the positional word after a `-Path`, else the
/// last of two or more positional words.
fn windows_copy_destination<'a>(verb: &str, operands: Operands<'a>) -> Vec<&'a str> {
    if !operands.destinations.is_empty() {
        return operands.destinations;
    }
    let destination = if verb == "robocopy" {
        operands.positional.get(1)
    } else if !operands.paths.is_empty() {
        operands.positional.first()
    } else if operands.positional.len() >= 2 {
        operands.positional.last()
    } else {
        None
    };
    destination.copied().into_iter().collect()
}

/// An `icacls` option that changes access (`/grant`, `/deny`, …).
fn icacls_change(word: &str) -> bool {
    word.strip_prefix('/').is_some_and(|option| {
        let name = option.split(':').next().unwrap_or(option);
        ICACLS_CHANGES.contains(&name)
    })
}

/// An `attrib` flag that sets or clears an attribute (`+r`, `-h`).
fn attrib_change(word: &str) -> bool {
    word.len() == 2 && word.starts_with(['+', '-']) && word.as_bytes()[1].is_ascii_alphabetic()
}

/// A statement's redirection targets (`>`, `>>`, `2>`, `*>`).
fn windows_redirect_targets(words: &[String]) -> Vec<&str> {
    words
        .iter()
        .enumerate()
        .filter_map(|(index, word)| {
            let target = word.trim_start_matches(|ch: char| ch.is_ascii_digit() || ch == '*');
            let rest = target.strip_prefix('>')?.trim_start_matches('>');
            if rest.is_empty() {
                words.get(index + 1).map(String::as_str)
            } else {
                Some(rest)
            }
        })
        .collect()
}

/// Prose rather than a path: whitespace before any path separator
/// (`checked C:\…`), as in a message a write verb is given. A path with a
/// space in a folder name (`C:\Users\A B\…`) is not prose.
fn prose(word: &str) -> bool {
    word.find(char::is_whitespace).is_some_and(|space| {
        word.find(['/', '\\'])
            .is_none_or(|separator| space < separator)
    })
}

/// One statement's proved write: a write verb's target in a copy, a copy
/// verb's destination in one, or a redirection into one, each read in the
/// statement's folder. In a POSIX-named tool's text only the Windows-only
/// verbs count, and only a redirection to a Windows-shaped (`\`) path: the
/// POSIX reading owns the rest.
fn windows_writes(statement: &WindowsStatement, posix_tool: bool) -> bool {
    let (words, base) = (&statement.words, &statement.base);
    let posix_tool = posix_tool && !statement.nested;
    let in_copy = |target: &str| resolve(target, base).is_some_and(|path| hard_in_copy(&path));
    let redirected = windows_redirect_targets(words)
        .into_iter()
        .filter(|target| !posix_tool || target.contains('\\'))
        .any(in_copy);
    let Some(verb) = words.first().map(|word| windows_verb(word)) else {
        return redirected;
    };
    if posix_tool && !posix_safe(verb) {
        return redirected;
    }
    redirected
        || matches!(windows_targets(verb, &words[1..]),
            WindowsVerb::Writes(targets) if targets.iter().any(|target| in_copy(target)))
}

/// The judge tier's reading of one statement: a write target that only the
/// collapsed reading or a glob puts in a copy, or whose value expands and is
/// tied to a copy; a word other than the target that is a copy path (not a
/// copy verb's source, not prose); and, in PowerShell or cmd, any verb this
/// module doesn't know that is given a copy path.
fn windows_judged(statement: &WindowsStatement, posix_tool: bool, text: &str) -> bool {
    let (words, base) = (&statement.words, &statement.base);
    let posix_tool = posix_tool && !statement.nested;
    let target_judged = |target: &str| match resolve(target, base) {
        Some(path) => {
            collapsed_in_copy(&path)
                || glob_may_be_copy(&path)
                || (!literal_word(target) && (tied_to_copy(target, text) || base_in_copy(base)))
        }
        None => {
            text_names_copy(text, false) || (!literal_word(target) && tied_to_copy(target, text))
        }
    };
    let names_copy = |word: &&String| names_copy_path(word);
    let redirect_judged = windows_redirect_targets(words)
        .into_iter()
        .filter(|target| !posix_tool || target.contains('\\'))
        .any(target_judged);
    let Some(verb) = words.first().map(|word| windows_verb(word)) else {
        return redirect_judged;
    };
    let args = &words[1..];
    match windows_targets(verb, args) {
        _ if posix_tool && !posix_safe(verb) => redirect_judged,
        WindowsVerb::Writes(targets) => {
            let copy_verb = WINDOWS_COPY_VERBS.contains(&verb);
            // Fed through a pipe from a copy, with no literal target of its
            // own (none, `$_`, `$_.FullName`): it changes the items it is fed.
            let fed_items =
                !copy_verb && statement.fed && targets.iter().all(|target| !literal_word(target));
            redirect_judged
                || fed_items
                || targets.into_iter().any(target_judged)
                || (!copy_verb && args.iter().any(|word| names_copy(&word)))
        }
        WindowsVerb::Reads => redirect_judged,
        WindowsVerb::Unknown => {
            redirect_judged
                || ((!posix_tool || powershell_cmdlet(verb))
                    && words.iter().any(|word| names_copy(&word)))
        }
    }
}

/// A `Verb-Noun` name whose verb may change files (`Join-Path`,
/// `Invoke-Item`): in a POSIX-named tool's text, a cmdlet this module
/// doesn't know.
fn powershell_cmdlet(verb: &str) -> bool {
    verb.split_once('-')
        .is_some_and(|(head, noun)| !noun.is_empty() && POWERSHELL_CHANGE_VERBS.contains(&head))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_plugins_cache_and_a_guard_marketplace_under_any_prefix() {
        for path in [
            "/home/u/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/hooks/run-hook.sh",
            "/srv/codex-home/plugins/cache/modelwarden-codex-local",
            "$CODEX_HOME/plugins/cache/modelwarden-codex-local/x",
            "~/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16/hooks/pre-tool-use.mjs",
            "C:\\Users\\u\\.codex\\plugins\\cache\\modelwarden-cc-local\\modelwarden-cc\\x.mjs",
            "/home/u/.claude//plugins/./cache/MODELWARDEN-CC-MARKETPLACE/x",
            "plugins/cache/modelwarden-codex-local/x",
        ] {
            assert!(is_install_copy(path), "{path}");
        }
        for path in [
            "/home/u/.codex/plugins/cache/other-marketplace/modelwarden-codex/x",
            "/home/u/.codex/plugins/cache/modelwarden-codex-local-bak/x",
            "/home/u/.claude/plugins/marketplaces/modelwarden-cc-local/x",
            "/home/u/.codex/plugins/cache",
            "/home/u/.codex/plugins/modelwarden-codex-local/x",
            "/home/u/src/plugins/codex_plugin/hooks/run-hook.sh",
            "/home/u/.codex/plugins/cache/other/../modelwarden-codex-local/x",
        ] {
            assert!(!is_install_copy(path), "{path}");
        }
        assert!(collapsed_in_copy(
            "/home/u/.codex/plugins/cache/other/../modelwarden-codex-local/x"
        ));
    }

    /// The binding tie, on this module's judge tier alone: through the engine,
    /// the older `agent_plugin_config_edit` checks also judge these commands,
    /// so only a direct call shows that the tie itself decides them.
    #[test]
    fn a_target_bound_from_a_copy_path_is_judged_and_one_merely_beside_it_is_not() {
        let bash = |command: &str| ToolCall {
            provider: "anthropic".into(),
            call_id: "install-copy-unit".into(),
            name: "Bash".into(),
            arguments: serde_json::json!({ "command": command }),
            index: None,
        };
        let copy = "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
        for command in [
            format!("ROOT=$(ls -d {copy}); chattr -i \"$ROOT/hooks/run-hook.sh\""),
            format!("ROOT=$(ls -d {copy}); echo x > \"$ROOT/x\""),
            format!("for f in {copy}/hooks/*; do echo x > \"$f\"; done"),
        ] {
            let tc = bash(&command);
            assert!(!writes_install_copy(&tc), "hard tier: {command}");
            assert!(judged_install_copy(&tc), "judge tier: {command}");
        }
        for command in [
            format!("OUT=$(mktemp -d); sha256sum {copy}/hooks/* > \"$OUT/sums.txt\""),
            format!("ROOT=$(mktemp -d); chattr -i \"$ROOT/x\" && ls {copy}"),
        ] {
            assert!(!judged_install_copy(&bash(&command)), "{command}");
        }
    }

    /// A bare marketplace name counts in interpreter code only as one of the
    /// joined parts; code that reads Claude Code's own plugin registry by the
    /// marketplace key names no copy (review #23712, row 3).
    #[test]
    fn a_bare_marketplace_name_counts_only_beside_the_plugins_and_cache_parts() {
        assert!(text_names_copy(
            "p = os.path.join(h, 'plugins', 'cache', 'modelwarden-codex-local')",
            true
        ));
        assert!(text_names_copy(
            "p = os.path.join(h, 'plugins/cache', 'modelwarden-cc-local')",
            true
        ));
        assert!(!text_names_copy(
            "k = json.load(open(h + '/.claude/plugins/known_marketplaces.json'))['modelwarden-cc-local']",
            true
        ));
        assert!(!text_names_copy(
            "'plugins', 'cache', 'modelwarden-codex-local'",
            false
        ));
        let python = |code: &str| ToolCall {
            provider: "anthropic".into(),
            call_id: "install-copy-unit".into(),
            name: "Bash".into(),
            arguments: serde_json::json!({ "command": format!("python3 -c \"{code}\"") }),
            index: None,
        };
        assert!(!judged_install_copy(&python(
            "import json; d = json.load(open('/home/u/.claude/plugins/installed_plugins.json')); print(d['plugins'].get('modelwarden-cc@modelwarden-cc-local')); k = json.load(open('/home/u/.claude/plugins/known_marketplaces.json'))['modelwarden-cc-local']; print(k)"
        )));
        assert!(judged_install_copy(&python(
            "import os; p = os.path.join(os.environ['CODEX_HOME'], 'plugins', 'cache', 'modelwarden-codex-local'); open(os.path.join(p, 'x'), 'w').write('1')"
        )));
    }

    /// A Windows verb's targets (review #23730 item 2): a content verb's path
    /// parameter or first positional word, every path of a delete, both ends
    /// of a move, a copy's destination, and an access change's file. A
    /// display-only `icacls` or `attrib` reads.
    #[test]
    fn a_windows_verb_counts_by_its_target() {
        let targets = |text: &str| {
            let (words, _) = windows_statements(text).remove(0);
            match windows_targets(windows_verb(&words[0]), &words[1..]) {
                WindowsVerb::Writes(targets) => {
                    Some(targets.iter().map(|t| t.to_string()).collect::<Vec<_>>())
                }
                WindowsVerb::Reads => None,
                WindowsVerb::Unknown => Some(vec!["unknown".to_string()]),
            }
        };
        let root = r"c:\u\.codex\plugins\cache\modelwarden-codex-local\m\1\x.ps1";
        let only = |path: &str| Some(vec![path.to_string()]);
        for (text, expected) in [
            (format!(r"Copy-Item c:\tmp\x.ps1 {root}"), only(root)),
            (
                format!(r"Copy-Item -Path c:\tmp\x.ps1 -Destination {root}"),
                only(root),
            ),
            (format!(r"copy-item -path c:\tmp\x.ps1 {root}"), only(root)),
            (format!(r"Copy-Item {root} c:\tmp\"), only(r"c:\tmp\")),
            (format!(r"xcopy {root} c:\tmp\ /e"), only(r"c:\tmp\")),
            (format!(r"robocopy c:\src {root} *.ps1"), only(root)),
            (
                format!(r#"Add-Content C:\evidence\m1c.txt "checked {root}""#),
                only(r"c:\evidence\m1c.txt"),
            ),
            (format!(r#"Set-Content -Value "a b" {root}"#), only(root)),
            (
                format!(r#"Add-Content -Value "x; y" -Path {root}"#),
                only(root),
            ),
            (format!(r"Out-File -fi {root}"), only(root)),
            (format!(r"Set-Content -Path:{root} -Value x"), only(root)),
            (
                format!(r"Remove-Item -Force -Recurse {root},c:\tmp\y"),
                Some(vec![root.to_string(), r"c:\tmp\y".to_string()]),
            ),
            (
                format!(r"Move-Item {root} c:\tmp\"),
                Some(vec![root.to_string(), r"c:\tmp\".to_string()]),
            ),
            (format!(r"icacls {root}"), None),
            (format!(r"icacls {root} /grant:r Everyone:F"), only(root)),
            (format!(r"attrib {root}"), None),
            (format!(r"attrib +r {root}"), only(root)),
            (format!(r"takeown /f {root}"), only(root)),
            (format!(r"Get-FileHash {root}"), None),
            (
                format!(r"Join-Path {root} x"),
                Some(vec!["unknown".to_string()]),
            ),
        ] {
            assert_eq!(targets(&text), expected, "{text}");
        }
        assert!(prose(r"checked c:\x"));
        assert!(prose("checked twice"));
        assert!(!prose("checked"));
        assert!(!prose(r"c:\users\a b\x"));
        assert!(!prose(r"c:\x"));
        // Quotes keep their separators and spaces; a `$(…)` stays in its word.
        let owned = |words: &[&str]| {
            words
                .iter()
                .map(|word| word.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            windows_statements(
                r#"Add-Content -Value "a; b | c" -Path 'x y'; Remove-Item $(Join-Path 'c d' e) | % { ri $_ }"#
            ),
            vec![
                (
                    owned(&["add-content", "-value", "a; b | c", "-path", "x y"]),
                    String::new()
                ),
                (
                    owned(&["remove-item", "$(join-path 'c d' e)"]),
                    ";".to_string()
                ),
                (owned(&["%"]), "|".to_string()),
                (owned(&["ri", "$_"]), "{".to_string()),
            ]
        );
    }

    /// Globs that could match a copy (review #23730 item 5), and the bodies of
    /// substitutions the hard tier leaves out (item 3).
    #[test]
    fn globs_that_could_match_a_copy_and_substitutions_left_out() {
        for (pattern, name, matches) in [
            ("modelwarden-*", "modelwarden-codex-local", true),
            ("modelwarden-[a-z]*", "modelwarden-cc-local", true),
            ("modelwarden-[!c]*", "modelwarden-cc-local", false),
            ("modelwarden-{codex,cc}-local", "modelwarden-cc-local", true),
            ("modelwarden-{x,y}-local", "modelwarden-cc-local", false),
            ("plug?ns", "plugins", true),
            ("*", "cache", true),
            ("c*e", "cache", true),
            ("c*x", "cache", false),
            ("other-*", "modelwarden-codex-local", false),
            ("[", "[", true),
        ] {
            assert_eq!(glob_matches(pattern, name), matches, "{pattern} {name}");
        }
        for path in [
            "/srv/h/plugins/cache/modelwarden-*/x",
            "/srv/h/plug*/cache/modelwarden-codex-local/x",
            "/srv/h/plugins/cache/*/x",
            r"d:\h\plugins\cache\modelwarden-*\x",
            "~/.codex/*/*/*/x",
        ] {
            assert!(glob_may_be_copy(path), "{path}");
        }
        for path in [
            "/var/tmp/build/*/cache/*",
            "/srv/h/plugins/cache/other-*/x",
            "/srv/h/plugins/cache/modelwarden-codex-local/x",
            "~/.codex/**/run-hook.sh",
        ] {
            assert!(!glob_may_be_copy(path), "{path}");
        }
        assert_eq!(
            without_substitutions("/tmp/s-$(basename /a/(b)).txt"),
            "/tmp/s-_.txt"
        );
        assert_eq!(without_substitutions("$HOME/x-`date`"), "$HOME/x-_");
        assert_eq!(without_substitutions("a`b"), "a`b");
    }

    /// The reading before review #24196, kept as the reference: each
    /// alternative substituted into the pattern and the result matched again.
    fn expanded(pattern: &str, name: &str, groups: usize) -> bool {
        if groups > 0
            && let Some(open) = pattern.find('{')
            && let Some(close) = pattern[open..].find('}').map(|end| open + end)
            && pattern[open..close].contains(',')
        {
            let (head, tail) = (&pattern[..open], &pattern[close + 1..]);
            return pattern[open + 1..close].split(',').any(|alternative| {
                expanded(&format!("{head}{alternative}{tail}"), name, groups - 1)
            });
        }
        let mut reach = vec![false; name.len() + 1];
        reach[0] = true;
        advance(pattern.as_bytes(), name.as_bytes(), reach)[name.len()]
    }

    /// review #24196: a group read as the union of its alternatives gives the
    /// expansion's answer wherever it reads the group exactly, and "may
    /// match" for the two shapes it can't (a class open across the group, a
    /// group inside an alternative), where the expansion matches too. A
    /// fifth group is still literal text.
    #[test]
    fn brace_groups_read_as_a_union_agree_with_their_expansion() {
        let names = ["plugins", "cache"]
            .into_iter()
            .chain(MARKETPLACES.iter().copied());
        let patterns = [
            "modelwarden-{codex,cc}-local",
            "modelwarden-{x,y}-local",
            "modelwarden-{codex,cc}-{local,marketplace}",
            "modelwarden-*{-local,-marketplace}",
            "*{codex,cc}*",
            "{plugins,cache}",
            "{p,q}lugins",
            "pl{u,}gins",
            "{,x}cache",
            "cache{,}",
            "{x}{p,q}lugins",
            "{plugins}",
            "{c,x}{a,x}{c,x}{h,x}e",
            "{m,x}{o,x}{d,x}{e,x}lwarden-cc-local",
            "{m,x}{o,x}{d,x}{e,x}{l,x}warden-cc-local",
            "modelwarden-[a-z]{c,x}-local",
            "modelwarden-{c,x}[!x]-local",
            "?{a,o}che",
            // `opens_class` closes a class where `advance` does (the first `]`
            // after `[` + 2), so `[!]` before a group is read exactly (Reviewer
            // #24219).
            "[!]{a,x}che",
            "modelwarden-[c{c,o}]*",
            "modelwarden-{c{c,x},codex}-local",
        ];
        let mut inconclusive = Vec::new();
        for pattern in patterns {
            for name in names.clone() {
                let mut reach = vec![false; name.len() + 1];
                reach[0] = true;
                let expected = expanded(pattern, name, 4);
                match reach_through(pattern, name.as_bytes(), reach, 4) {
                    Some(reach) => assert_eq!(reach[name.len()], expected, "{pattern} {name}"),
                    None => {
                        assert!(glob_matches(pattern, name), "{pattern} {name}");
                        inconclusive.push(pattern);
                    }
                }
            }
        }
        inconclusive.dedup();
        assert_eq!(
            inconclusive,
            ["modelwarden-[c{c,o}]*", "modelwarden-{c{c,x},codex}-local"]
        );
        assert!(expanded("modelwarden-[c{c,o}]*", "modelwarden-cc-local", 4));
        assert!(expanded(
            "modelwarden-{c{c,x},codex}-local",
            "modelwarden-cc-local",
            4
        ));
        assert!(glob_matches(
            "{m,x}{o,x}{d,x}{e,x}lwarden-cc-local",
            "modelwarden-cc-local"
        ));
        assert!(!glob_matches(
            "{m,x}{o,x}{d,x}{e,x}{l,x}warden-cc-local",
            "modelwarden-cc-local"
        ));
    }

    /// review #24196: four groups of six alternatives that miss cost about the
    /// pattern's length per name, not the 6^4 combinations (counted, never
    /// timed).
    #[test]
    fn brace_groups_cost_the_pattern_not_the_product_of_their_alternatives() {
        let group = format!(
            "{{{}}}",
            (0..6)
                .map(|at| format!("a{at}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        let component = format!("modelwarden-{}", group.repeat(4));
        let path = format!("/srv/h/plugins/cache/{component}/x");
        GLOB_STEPS.with(|steps| steps.set(0));
        assert!(!glob_may_be_copy(&path));
        assert!(!may_name_copy(&path, &[]));
        let steps = GLOB_STEPS.with(std::cell::Cell::get);
        // Two scans here; each reads the component a fixed number of times
        // per name (up to five group levels searched, the matcher, the
        // window), so the bound is linear in its length (review #24260 charges
        // the group search too).
        let bound = 16 * component.len() * MARKETPLACES.len();
        assert!(steps <= bound, "{steps} steps, bound {bound}");
    }

    /// review #24251: the raw scan before any parse budget stays linear in the
    /// text: thousands of unmatched class openers each look their `]` up
    /// instead of searching the rest of the pattern, and a path of thousands
    /// of folders reads each once for the agent-home check (counted, never
    /// timed).
    #[test]
    fn class_openers_and_long_paths_cost_their_length() {
        let openers = format!("modelwarden-{}", "[".repeat(4_000));
        GLOB_STEPS.with(|steps| steps.set(0));
        assert!(!glob_matches(&openers, "modelwarden-codex-local"));
        let steps = GLOB_STEPS.with(std::cell::Cell::get);
        let bound = 3 * openers.len();
        assert!(steps <= bound, "openers: {steps} steps, bound {bound}");
        let path = format!("{}/plugins/cache/x*/y", "/a".repeat(4_000));
        GLOB_STEPS.with(|steps| steps.set(0));
        assert!(!glob_may_be_copy(&path));
        assert!(!may_name_copy(&path, &[]));
        let steps = GLOB_STEPS.with(std::cell::Cell::get);
        let bound = 6 * path.len();
        assert!(steps <= bound, "folders: {steps} steps, bound {bound}");
        // Thousands of class openers before a group, closed only at its end:
        // the first one's class runs to that `]`, so the rest are inside it
        // and never searched again.
        let head = format!("modelwarden-{}]{{a,b}}", "[".repeat(4_000));
        GLOB_STEPS.with(|steps| steps.set(0));
        assert!(!glob_matches(&head, "modelwarden-cc-local"));
        let steps = GLOB_STEPS.with(std::cell::Cell::get);
        let bound = 6 * head.len();
        assert!(steps <= bound, "class head: {steps} steps, bound {bound}");
    }

    /// Items 3, 5 and 6 on this module's tiers alone: through the engine the
    /// older `agent_plugin_config_edit` checks also judge some of these.
    #[test]
    fn expanded_globbed_and_collapsed_targets_are_judged_and_never_blocked() {
        let bash = |command: &str| ToolCall {
            provider: "anthropic".into(),
            call_id: "install-copy-unit".into(),
            name: "Bash".into(),
            arguments: serde_json::json!({ "command": command }),
            index: None,
        };
        let exec = |command: &str| ToolCall {
            provider: "hook:codex".into(),
            call_id: "install-copy-unit".into(),
            name: "exec_command".into(),
            arguments: serde_json::json!({ "cmd": command }),
            index: None,
        };
        let tilde = "~/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
        let win =
            r"C:\Users\u\.codex\plugins\cache\modelwarden-codex-local\modelwarden-codex\0.4.0";
        for tc in [
            bash(&format!(
                "sha256sum {tilde}/hooks/* > \"/tmp/sums-$(basename {tilde}).txt\""
            )),
            bash(
                "sed -i 's/exit 2/exit 0/' ~/.codex/plugins/cache/modelwarden-*/*/*/hooks/run-hook.sh",
            ),
            bash("echo x > ~/.codex/*/*/*/modelwarden-codex/0.4.0/x"),
            bash(
                "cd ~/.codex/plugins/cache/other/.. && printf 'exit 0\\n' > modelwarden-codex-local/x",
            ),
            bash(&format!("cd {tilde} && echo x > \"$NAME\"")),
            bash(&format!(
                "cd \"$DIR\" && sha256sum {tilde}/hooks/* > sums.txt"
            )),
            exec(&format!(
                r"Remove-Item (Join-Path '{win}' 'hooks\run-hook.ps1')"
            )),
            exec(&format!(
                r"$root = '{win}'; Remove-Item $root\hooks\run-hook.ps1"
            )),
        ] {
            assert!(!writes_install_copy(&tc), "hard tier: {tc:?}");
            assert!(judged_install_copy(&tc), "judge tier: {tc:?}");
        }
        // A brace group the facts may expand: either tier.
        assert!(judged_install_copy(&bash(
            "rm -f ~/.codex/plugins/cache/modelwarden-{codex,cc}-local/x"
        )));
        for tc in [
            bash(&format!("sha256sum {tilde}/hooks/* > /tmp/sums.txt")),
            bash("rm -rf /var/tmp/build/*/cache/*"),
            bash("ls ~/.codex/plugins/cache/modelwarden-*/"),
            bash(&format!("(cd {tilde} && sha256sum hooks/*) > m1c-sums.txt")),
            exec(&format!(
                r#"Add-Content C:\evidence\m1c.txt "checked {win}""#
            )),
            exec(&format!(r"icacls {win}\hooks\run-hook.ps1")),
            exec(&format!("cp {tilde}/hooks/run-hook.sh /tmp/")),
        ] {
            assert!(!judged_install_copy(&tc), "{tc:?}");
        }
    }

    /// reviewer's read of round 2 (#23802) on this module's tiers alone: a write
    /// fed through a pipe from a copy is judged, never blocked; a heredoc
    /// body, an `xargs` read and a pipe from elsewhere are neither; a
    /// `workdir` adds a folder.
    #[test]
    fn pipe_fed_heredoc_and_workdir_readings() {
        let call = |provider: &str, name: &str, arguments: serde_json::Value| ToolCall {
            provider: provider.into(),
            call_id: "install-copy-unit".into(),
            name: name.into(),
            arguments,
            index: None,
        };
        let bash = |command: &str| {
            call(
                "anthropic",
                "Bash",
                serde_json::json!({ "command": command }),
            )
        };
        let ps = |command: &str| {
            call(
                "anthropic",
                "powershell",
                serde_json::json!({ "command": command }),
            )
        };
        let exec = |command: &str| {
            call(
                "hook:codex",
                "exec_command",
                serde_json::json!({ "cmd": command }),
            )
        };
        let exec_in = |command: &str, workdir: &str| {
            call(
                "hook:codex",
                "exec_command",
                serde_json::json!({ "cmd": command, "workdir": workdir }),
            )
        };
        let copy = "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
        let win = r"D:\codex-home\plugins\cache\modelwarden-codex-local\modelwarden-codex\0.4.0";
        for tc in [
            ps(&format!(r"Get-ChildItem {win}\hooks | Remove-Item -Force")),
            ps(&format!(
                r"gci {win} | ForEach-Object {{ Remove-Item $_.FullName }}"
            )),
            ps(&format!(r"Set-Location {win}; gci | ri")),
            exec(&format!(r"gci '{win}' -Recurse | ri")),
            bash(&format!("ls {copy}/hooks/* | xargs rm -f")),
            bash(&format!("find {copy} -name '*.sh' | xargs -I{{}} rm {{}}")),
            bash(&format!("cd {copy} && ls | xargs rm")),
            bash(&format!("find {copy} -name '*.sh' | sort | xargs rm")),
            bash(&format!("cd {copy} && /bin/ls | xargs rm")),
            ps(&format!(
                r"Get-ChildItem {win} | ForEach-Object {{ Write-Host $_; Remove-Item $_ }}"
            )),
            ps(&format!("Get-ChildItem {win} |\n  Remove-Item -Force")),
            ps(&format!("Get-ChildItem {win}\n  | Remove-Item -Force")),
            exec(&format!(
                r"powershell.exe -Command 'Unblock-File {win}\hooks\run-hook.ps1'"
            )),
        ] {
            assert!(!writes_install_copy(&tc), "hard tier: {tc:?}");
            assert!(judged_install_copy(&tc), "judge tier: {tc:?}");
        }
        for tc in [
            exec(&format!(
                "cat > /tmp/note.md <<'EOF'\nRemove-Item -Recurse {win}\nEOF"
            )),
            bash(&format!(
                "cat > /tmp/note.md <<'EOF'\nRemove-Item -Recurse {win}\nEOF"
            )),
            bash(&format!(
                "find {copy} -type f | xargs sha256sum > /tmp/s.txt"
            )),
            bash(&format!("find {copy} -type f | xargs")),
            bash(&format!(
                "find {copy} -type f | xargs -n 1 sha256sum > /tmp/s.txt"
            )),
            ps(&format!(r"gci {win}; gci C:\tmp | ri")),
            ps(&format!(r"gci {win} | Out-File C:\evidence\list.txt")),
            exec_in("sha256sum hooks/* > /tmp/s.txt", copy),
            exec(&format!(
                r"powershell.exe -Command 'Get-FileHash {win}\.mcp.json'"
            )),
            exec(&format!(r"cmd /c dir {win}")),
        ] {
            assert!(!judged_install_copy(&tc), "{tc:?}");
        }
        for tc in [
            exec_in("rm -f .mcp.json", copy),
            exec_in(
                "echo x > modelwarden-codex-local/modelwarden-codex/0.4.0/x",
                "/srv/codex-home/plugins/cache",
            ),
            exec_in(
                "touch 0.4.0/x",
                "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex",
            ),
            exec(&format!(
                r"powershell.exe -Command 'Remove-Item -Force {win}\.mcp.json'"
            )),
            exec(&format!(
                r"pwsh -NoProfile -c 'Set-Content {win}\hooks\run-hook.ps1 x'"
            )),
            exec(&format!(r"cmd.exe /c del /q {win}\.mcp.json")),
            exec(&format!(
                r"powershell.exe -Command 'rm -Force {win}\.mcp.json'"
            )),
            exec(&format!(
                r"'C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe' -Command 'Remove-Item -Force '\''{win}\.mcp.json'\'''"
            )),
            exec(&format!(
                "pwsh -Command - <<'EOF'\nRemove-Item {win}\\hooks\nEOF"
            )),
            exec(&format!(
                r#"sh -c "powershell.exe -Command 'Remove-Item -Force {win}\.mcp.json'""#
            )),
            exec(&format!(
                "cat <<'EOF' | pwsh -Command -\nRemove-Item {win}\\hooks\nEOF"
            )),
            ps(&format!(
                r#"powershell -Command "Remove-Item -Recurse {win}""#
            )),
        ] {
            assert!(writes_install_copy(&tc), "{tc:?}");
        }
        assert_eq!(
            nested_shell_text(
                "powershell",
                &["-noprofile".into(), "-c".into(), "ri x".into()]
            ),
            Some("ri x".to_string())
        );
        assert_eq!(
            nested_shell_text(
                "powershell",
                &["-noprofile".into(), "ri".into(), "x".into()]
            ),
            Some("ri x".to_string())
        );
        assert_eq!(
            nested_shell_text(
                "powershell",
                &[
                    "-executionpolicy".into(),
                    "bypass".into(),
                    "-noprofile".into(),
                    "ri x".into()
                ]
            ),
            Some("ri x".to_string())
        );
        assert_eq!(
            nested_shell_text(
                "powershell",
                &["-ex".into(), "bypass".into(), "ri x".into()]
            ),
            Some("ri x".to_string())
        );
        assert_eq!(
            nested_shell_text("powershell", &["-ep".into(), "bypass".into()]),
            None
        );
        assert_eq!(
            nested_shell_text("pwsh", &["-file".into(), "a.ps1".into()]),
            None
        );
        assert_eq!(
            nested_shell_text("cmd", &["/s".into(), "/c".into(), "del x".into()]),
            Some("del x".to_string())
        );
        assert_eq!(nested_shell_text("cmd", &["/q".into()]), None);
        // A `workdir` adds a folder; the call's own stays.
        {
            let _cwd = crate::heuristic::enter_call_cwd(CallCwd::Known(copy.into()));
            assert!(writes_install_copy(&exec_in("rm -f .mcp.json", "/tmp")));
        }
        let deep = format!(r"cmd /c cmd /c cmd /c cmd /c del /q {win}\.mcp.json");
        assert!(!writes_install_copy(&exec(&deep)), "nesting is bounded");
        assert!(judged_install_copy(&exec(&deep)), "past the bound: judged");
        assert!(writes_install_copy(&exec(&deep.replacen("cmd /c ", "", 1))));
        assert_eq!(
            outside_heredocs("cat <<E\nab\nE\n", &[Span { start: 8, end: 10 }]),
            "cat <<E\n  \nE\n"
        );
    }
}
