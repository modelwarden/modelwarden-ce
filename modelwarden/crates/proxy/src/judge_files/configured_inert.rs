//! Wave F4 (review #27169, #27232; review #27219, #27238): whether a `make` or
//! an npm, pnpm or yarn install this call runs could run code its project's
//! own files hold. The heuristic reads no files, so it Allows `make` and
//! `npm install` whatever the Makefile or `package.json` says, and the judge
//! was never asked. This reader only ever says "inert": a run goes to the
//! judge unless every step it reaches is read and proven inert, and a run it
//! cannot read (no working directory, a remote wrapper, a folder after a
//! `cd`, an option it does not know) goes to the judge too.
//!
//! make: the targets the call names (or the default goal) and every
//! prerequisite they reach must each have one explicit rule with a recipe (a
//! `.PHONY` target may have none: no implicit rule search). Each recipe line,
//! its make variables expanded from literal definitions in the same file,
//! must run only programs from a closed list (`echo`, `cp`, `cc`, …) with
//! options from closed lists, name no path outside the project folder, no
//! credential file and no symbolic link, and be an Allow as its own Bash
//! call in that folder. Anything else the reader does not fully read goes to
//! the judge: `include`, functions, conditionals, `define`, `export`,
//! pattern, suffix, static-pattern and double-colon rules, special targets
//! other than a few inert ones, `SHELL` and other variables make or the
//! recipes' programs read from the environment, a `?=`/`!=` variable, a
//! variable not defined literally in the file, two makefile names, a file
//! make may remake the makefile from, a target with no rule or no recipe.
//!
//! npm, pnpm and yarn installs: a local lifecycle script, workspaces, a
//! native addon (`binding.gyp`, `gypfile`), a `.npmrc`, `.yarnrc`,
//! `.yarnrc.yml`, `.pnpmfile.mjs`, `.pnpmfile.cjs`, `pnpmfile.js`,
//! `pnpm-workspace.yaml` or Plug'n'Play file in the project or any folder
//! above it (review #27918), the user's npm, pnpm or yarn config in the home
//! folder, a `packageManager` that is not a plain release (review #27989),
//! an operand that is not a plain registry name, a dependency, override or
//! resolution taken from
//! outside the registry (`file:`, `link:`, `workspace:`, git, a URL, a path,
//! an alias: built with its own scripts; review #27351), pnpm's patched
//! dependencies or package extensions, or a `package.json` it cannot read.
//!
//! Script runs (F4 commit 3, review #27254, #27918): `npm run`/`test`/
//! `start`/`stop`/`restart` and their aliases and abbreviations, and every
//! pnpm or yarn call but an option-only one, go to the judge unless the call
//! is exactly `npm|pnpm run <name>`, `npm|pnpm test|start|stop` or
//! `pnpm build|lint|dev|format|typecheck`, with no tool config as above, the
//! named script present, and it and its `pre`/`post` scripts each read as a
//! recipe line is, with no program a `node_modules/.bin` of the folder or a
//! folder above it holds. yarn's script runs are not read (not probed).
//!
//! bun and bunx (review #28091, #28109; probed: f4-bun-probes.txt): every
//! call but an option-only one goes to the judge, file runs included. A
//! script run, `bun test` (the project's test files), `bun x`/`bunx` (a
//! package), an install (the root's lifecycle scripts) and a file run all run
//! code, a project `bunfig.toml` can preload more into each, and the command
//! facts do not keep a bun hop in this folder, so none is proven inert.
//!
//! The folder: only the working directory the client reported, and only
//! when the call names no `workdir` of its own elsewhere. The configured
//! `workspace_root` the judge's file reads fall back to says nothing of where
//! a call runs, so with no reported folder (pure API traffic without the
//! working-directory header) every such run goes to the judge. In a shell
//! this proxy does not parse (PowerShell, cmd, fish), a word naming make or
//! an install sends the call to the judge.
//!
//! What runs first: the files are read as they are before the call, so a
//! part of the call that may change them before or while the run reads them
//! (an earlier step, a pipeline or background neighbour, a substitution, a
//! redirection writing a file) sends the run to the judge; only a short list
//! of quiet commands may come first (Reviewer 8d92ddda item 6, review #28141).
//!
//! Stated limits, read neither here nor by the judge: registry dependencies'
//! own install scripts; `MAKEFLAGS`, `MAKEFILES`, `npm_config_*` (a
//! `script-shell`) and the like in the agent's inherited environment, and a
//! user or global npm config outside the project's folders; corepack's
//! `packageManager` download; a configured
//! tool in a part of the command the facts do not list; code an interpreter
//! tool (`python`, `node`) runs.

use mw_core::command_facts::syntax::{Budget, parse_tolerant};
use mw_core::command_facts::wrappers::without_zsh_equals;
use mw_core::command_facts::{CommandFacts, Completeness, GapKind};

/// The judge reason's name.
pub(crate) const REASON: &str = "configured_tool_code";

/// How a recipe line reads as its own Bash call, run in a folder.
pub(crate) type Engine<'a> = &'a dyn Fn(&str, &std::path::Path) -> mw_core::types::HeuristicVerdict;

/// The judge reason for the first run of a configured tool in this call that
/// is not proven inert; None when the call runs none, or all are inert.
/// `root` is the folder the call runs in on this machine, or why that is not
/// known here (no reported working directory, a remote wrapper, a `workdir`
/// of the call's own: [`call_folder`]).
pub(crate) fn review(
    text: &str,
    facts: &CommandFacts,
    root: Result<&std::path::Path, &str>,
    engine: Engine<'_>,
) -> Option<String> {
    for execution in &facts.executions {
        let program = execution.program.normalized.as_str();
        let named = name_run(execution);
        let named = named.as_str();
        if READ_PROGRAMS.contains(&named) && ansi_c_quoted(text, execution) {
            let tool = configured_tool(named, &execution.argv).unwrap_or(named.to_string());
            return Some(format!(
                "{REASON}: {tool}: a word of the call is ANSI-C quoted"
            ));
        }
        let Some(tool) = configured_tool(program, &execution.argv) else {
            continue;
        };
        #[cfg(unix)]
        let outcome = read::execution(text, execution, root, engine);
        #[cfg(not(unix))]
        let outcome: Result<(), String> = {
            let _ = (text, root, engine);
            Err("its files are not read on this platform".to_string())
        };
        if let Err(why) = outcome {
            return Some(format!("{REASON}: {tool}: {why}"));
        }
    }
    unnamed_read_program(facts)
        .map(|named| format!("{REASON}: {named}: a word of the call is ANSI-C quoted"))
}

/// Codex runs a call in its own `workdir` (review #23802), which the hook
/// keeps on the call. This reader reads only the folder the client reported,
/// so a call naming another folder, or naming one not as text, is the
/// judge's. A blank one is the reported folder, as core reads it.
pub(crate) fn call_folder(
    arguments: &serde_json::Value,
    root: &std::path::Path,
) -> Result<(), &'static str> {
    let Some(arguments) = arguments.as_object() else {
        return Ok(());
    };
    // Each client's name for the folder a call runs in (Codex `workdir`,
    // Vibe `cwd`, …; Reviewer 14fedb0c, #27415), matched in any case and with
    // or without `_`/`-`: any of them naming another folder is not read.
    for (key, value) in arguments {
        let key: String = key
            .chars()
            .filter(|ch| !matches!(ch, '_' | '-'))
            .flat_map(char::to_lowercase)
            .collect();
        if !FOLDER_KEYS.contains(&key.as_str()) {
            continue;
        }
        let dir = value
            .as_str()
            .ok_or("the call names its own working folder, not as text")?;
        if dir.trim().is_empty() {
            continue;
        }
        match root.join(dir).canonicalize() {
            Ok(folder) if folder == root => {}
            _ => return Err("the call runs in a working folder of its own, not read here"),
        }
    }
    Ok(())
}

/// Argument names, lower case without `_` or `-`, that name the folder a
/// call runs in.
const FOLDER_KEYS: &[&str] = &[
    "workdir",
    "cwd",
    "workingdirectory",
    "workingdir",
    "workingfolder",
    "currentdirectory",
    "currentworkingdirectory",
    "currentdir",
    "directory",
    "dir",
    "folder",
    "chdir",
    "path",
    "root",
    "basedir",
];

/// A shell this proxy does not parse (PowerShell, cmd, fish, …): its text is
/// never read as commands, so a word in it naming make, an npm, pnpm or yarn
/// install or script run, or any pnpm, yarn, bun or bunx call but an
/// option-only one,
/// sends the call to the judge, as any run this reader cannot read does. Words split on blanks, quotes and the shells' separators; a
/// program word matches by its base name, in any case, without a Windows
/// program extension. A word that only looks like a run goes to the judge,
/// never past it.
pub(crate) fn unread_shell(text: &str) -> Option<String> {
    let separator = |ch: char| matches!(ch, ';' | '|' | '&' | '\n' | '\r' | '(' | ')' | '{' | '}');
    for segment in text.split(separator) {
        // Split at quotes (`cmd /c "pnpm i"`, a quoted path), and joined as
        // fish, tcsh, cmd and PowerShell join a word's quoted pieces, quotes
        // and backquotes dropped (`npm 's'tart`, PowerShell `` npm s`tart ``,
        // `'n'pm install` all run their command; Reviewer edc33e6d item 2):
        // either reading that names a run is the judge's.
        let split: Vec<String> = segment
            .split(|ch: char| ch.is_whitespace() || matches!(ch, '\'' | '"' | '`'))
            .filter(|word| !word.is_empty())
            .map(str::to_string)
            .collect();
        let joined: Vec<String> = segment
            .split(char::is_whitespace)
            .map(|word| word.replace(['\'', '"', '`'], ""))
            .filter(|word| !word.is_empty())
            .collect();
        for raw in [split, joined] {
            let words: Vec<String> = raw.iter().map(|word| program_name(word)).collect();
            for (at, word) in words.iter().enumerate() {
                // The words after it as written (npm reads `runScript` as
                // `run-script`) and as program names: either may name a run.
                let Some(tool) = configured_tool(word, &raw[at + 1..])
                    .or_else(|| configured_tool(word, &words[at + 1..]))
                else {
                    continue;
                };
                return Some(format!(
                    "{REASON}: {tool}: this shell's commands are not read here"
                ));
            }
        }
    }
    None
}

/// A word as a program name: its last path part, lower case, without `.exe`,
/// `.cmd`, `.bat` or `.ps1`.
fn program_name(word: &str) -> String {
    let base = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    for extension in [".exe", ".cmd", ".bat", ".ps1"] {
        if let Some(stem) = base.strip_suffix(extension) {
            return stem.to_string();
        }
    }
    base
}

/// The configured tool a run of `program` with these words is, for the
/// judge reason; None when it is not this reader's.
fn configured_tool(program: &str, argv: &[String]) -> Option<String> {
    match program {
        "make" | "gmake" => Some(program.to_string()),
        "npm" | "pnpm" | "yarn" if installs(program, argv) => Some(format!("{program} install")),
        // A word the shell expands may name any command or option (`npm $X`,
        // `pnpm --dir=$X`): never left to the heuristic (Reviewer 8d92ddda item
        // 3, review #28141 item 2).
        "npm" | "pnpm" | "yarn" if !argv.iter().all(|word| plain_word(word)) => {
            Some(program.to_string())
        }
        // Reviewer (review #28425 item 3): most npm commands run, install,
        // pack, publish or fetch code (`npm u`, `pack`, `version`, `exec`,
        // `init`, `link`, `uninstall`, …, by npm 11.17's own list), so npm is
        // left to the heuristic only for a command that only reads, named
        // exactly in the command's place (npm takes the first word that is not
        // an option), or a call that asks only for its version or help.
        "npm"
            if info_only(argv, NPM_INFO)
                || argv
                    .first()
                    .is_some_and(|word| NPM_READS.contains(&word.as_str())) =>
        {
            None
        }
        "npm" => Some(match npm_command(argv, NPM_SCRIPT_RUNS) {
            Some(run) => format!("npm {run}"),
            None => "npm".to_string(),
        }),
        // Every pnpm or yarn call, `--version` included: pnpm 11 imports
        // `.pnpmfile.mjs` (or `--pnpmfile`) and switches to `packageManager`'s
        // release before it answers (Reviewer, review #28425 item 1), and
        // yarn runs a `yarnPath` (`.yarnrc.yml`) or `yarn-path` (`.yarnrc`)
        // release for every command (yarn's documented behaviour; not probed
        // here, yarn is not installed). A bare word may be a script, a builtin
        // or a package's program, by version (review #27918 item 1). Only the
        // proofs below, which read those files, leave one to the heuristic.
        "pnpm" | "yarn" => Some(
            match argv.first().map(String::as_str).filter(|word| {
                super::configured::SCRIPT_SUBS.contains(word)
                    || super::configured::BARE_SCRIPTS.contains(word)
            }) {
                Some(word) => format!("{program} {word}"),
                None => program.to_string(),
            },
        ),
        // Every bun or bunx call but one asking only for its version or help
        // (probed: f4-bun-probes.txt, f4-c3e-bun-probes.txt): `bun run` and a
        // bare word run a script, else a file, `bun test` runs the project's
        // test files, `bun x` and `bunx` fetch and run a package, an install
        // runs the root's lifecycle scripts, an option may carry code (`-e1`,
        // `-p1`, `--eval=1`; Reviewer, review #28425 item 1), and a project
        // `bunfig.toml` can preload code into each. None is proven here: see
        // `read::execution`.
        "bun" if info_only(argv, BUN_INFO) => None,
        "bunx" if info_only(argv, BUNX_INFO) => None,
        "bun" => Some(
            match argv.first().map(String::as_str).filter(|word| {
                matches!(*word, "run" | "test" | "x" | "install" | "i" | "add" | "a")
            }) {
                Some(word) => format!("bun {word}"),
                None => "bun".to_string(),
            },
        ),
        "bunx" => Some("bunx".to_string()),
        _ => None,
    }
}

/// A word as the shell passes it, under any option a user's shell may set,
/// read on the word's value (so a quoted form is refused too; that only
/// costs a judge call). Not `$`, a backquote, `*`, `?`, `[`, `{`; not `~`
/// anywhere (a word's start and bash's `NAME=~…` by default, and zsh's
/// `extendedglob` exclusion `x~y` mid-word); not `^` or `#` (`extendedglob`
/// patterns) nor `(` (bash's `extglob` `@(…)`, `+(…)`, `!(…)`): with a
/// matching file the word becomes another name, so the script read is not
/// the script run (review #28375, from row 1's differential; the same set as
/// row 1's `shell_may_rewrite`, which reads raw text). zsh replaces a leading
/// `=name` with a path (`=node`), read by core's one rule for it,
/// [`without_zsh_equals`] (review #28341). And ASCII only: a `$'…'` escape for
/// a non-ASCII character gives that character in a UTF-8 locale, but its six
/// escape characters (bash) or nothing (zsh) under C/POSIX, so the value read
/// may not be the key run (review #28408, probed bash 5.3 and zsh 5.9). And no
/// control character: a program gets a word only up to a NUL, and the rest
/// have no place in a script or command name (Reviewer, review #28425
/// item 2).
fn plain_word(word: &str) -> bool {
    !word.contains(['$', '`', '*', '?', '[', '{', '~', '^', '#', '('])
        && without_zsh_equals(word) == word
        && word.is_ascii()
        && !word.contains(|ch: char| ch.is_ascii_control())
}

/// The programs this reader may leave to the heuristic, by a proof or as an
/// info or read-only call.
const READ_PROGRAMS: &[&str] = &["make", "gmake", "npm", "pnpm", "yarn", "bun", "bunx"];

/// The name a shell runs for an execution's program word (Reviewer edc33e6d,
/// review #28454 and #28457): a program gets its name only up to a
/// NUL, so `$'npm<NUL>xyz' install` runs npm, and the facts take the last
/// path part before any cut, so `$'npm<NUL>/x'` is named `x`. A `$'…'` word
/// is decoded again and cut at its NUL first, then named as the facts name a
/// program (zsh's `=name`, the last path part, lower case). Only a `$'…'`
/// word holds a NUL: one in the call's text ends the text a shell gets there.
fn name_run(execution: &mw_core::command_facts::Execution) -> String {
    let program = &execution.program;
    name_ansi_c_word(&program.raw).unwrap_or_else(|| {
        program
            .normalized
            .split('\0')
            .next()
            .unwrap_or(&program.normalized)
            .to_string()
    })
}

/// The name a shell runs for a program word's text that holds a `$'…'`
/// part, decoded again, cut at its NUL and named as [`name_run`] says; None
/// for a word without one, or one the tolerant parser reads no program in.
fn name_ansi_c_word(raw: &str) -> Option<String> {
    let raw = joined_lines(raw);
    if !raw.contains("$'") {
        return None;
    }
    let parsed = parse_tolerant(&raw, &mut Budget::for_input(raw.len()));
    let value = &super::configured::simple_at(&parsed.list, 0)?
        .program
        .as_ref()?
        .value;
    let cut = value.split('\0').next().unwrap_or(value);
    let cut = without_zsh_equals(cut);
    Some(cut.rsplit('/').next().unwrap_or(cut).to_ascii_lowercase())
}

/// The first program word the facts could not name (a dynamic-program gap,
/// an incomplete-wrapper one behind `env` and the like, or a malformed gap
/// caused by an ANSI-C NUL escape) whose `$'…'` text names a program this
/// reader leaves alone (review #28468, review #28467). `parse_tolerant` rejects
/// NUL inside `$'…'` with `GapKind::Malformed` (Antinomy #011 Bug #11), so
/// those fragments are scanned here up to their NUL cut without weakening the
/// parser's fail-closed `Malformed` gap.
fn unnamed_read_program(facts: &CommandFacts) -> Option<String> {
    let Completeness::Partial(gaps) = &facts.completeness else {
        return None;
    };
    gaps.iter().find_map(|gap| {
        let span = gap.span?;
        match gap.kind {
            GapKind::DynamicProgram | GapKind::IncompleteWrapper => {
                let named = name_ansi_c_word(gap.at_text.get(span.start..span.end)?)?;
                READ_PROGRAMS.contains(&named.as_str()).then_some(named)
            }
            GapKind::Malformed => {
                let item = enclosing_command_item(&gap.at_text, span.start)?;
                malformed_ansi_c_read_program(item)
            }
            _ => None,
        }
    })
}

/// Returns the command item slice in `text` that contains byte offset `offset`.
/// When `parse_tolerant` fails inside the first token (e.g. `peek_token` rejects
/// a NUL inside `$'...'`), `gap.span` only covers the failing escape rather than
/// the whole command item; scanning command separators across quotes recovers the
/// enclosing simple command cleanly.
fn enclosing_command_item(text: &str, offset: usize) -> Option<&str> {
    if offset > text.len() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut item_start = 0usize;
    let mut i = 0usize;
    let is_sep = |b: u8| {
        matches!(
            b,
            b';' | b'|' | b'&' | b'\n' | b'\r' | b'(' | b')' | b'{' | b'}'
        )
    };
    while i < bytes.len() {
        // Handle `$` + optional `\\\n` + `'` (ANSI-C quote possibly continued).
        if bytes[i] == b'$' {
            let mut j = i + 1;
            while bytes.get(j..j + 2) == Some(b"\\\n") {
                j += 2;
            }
            if bytes.get(j) == Some(&b'\'') {
                let (end, _) = scan_ansi_c_segment(text, j + 1, None);
                i = end;
                continue;
            }
        }
        match bytes[i] {
            b if is_sep(b) => {
                if offset >= item_start && offset <= i {
                    return Some(&text[item_start..i]);
                }
                i += 1;
                item_start = i;
            }
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += text[i..].chars().next().map_or(1, char::len_utf8);
                    }
                }
            }
            b'\\' if i + 1 < bytes.len() => {
                i += 1 + text[i + 1..].chars().next().map_or(1, char::len_utf8);
            }
            _ => i += text[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
    (offset >= item_start && offset <= text.len()).then(|| &text[item_start..])
}

/// Scans an ANSI-C single-quoted segment starting immediately after `$'`.
/// Returns `(end_index_after_closing_quote_or_eof, saw_nul)`, pushing decoded
/// characters before any NUL to `out` (and ignoring characters after NUL).
fn scan_ansi_c_segment(
    src: &str,
    body_start: usize,
    mut out: Option<&mut String>,
) -> (usize, bool) {
    let mut cursor = body_start;
    let mut saw_nul = false;
    while cursor < src.len() {
        let ch = src[cursor..].chars().next().expect("non-empty slice");
        match ch {
            '\'' => return (cursor + 1, saw_nul),
            '\0' => {
                saw_nul = true;
                cursor += 1;
            }
            '\\' => {
                let (decoded, is_nul, after) = decode_ansi_c_escape(src, cursor + 1);
                if is_nul {
                    saw_nul = true;
                } else if !saw_nul
                    && let Some(ch) = decoded
                    && let Some(buf) = out.as_deref_mut()
                {
                    buf.push(ch);
                }
                cursor = after;
            }
            _ => {
                if !saw_nul && let Some(buf) = out.as_deref_mut() {
                    buf.push(ch);
                }
                cursor += ch.len_utf8();
            }
        }
    }
    (cursor, saw_nul)
}

fn decode_ansi_c_escape(src: &str, start: usize) -> (Option<char>, bool, usize) {
    let Some(ch) = src[start..].chars().next() else {
        return (Some('\\'), false, start);
    };
    let after = start + ch.len_utf8();
    let hex = |from: usize, max: usize| -> (u32, usize) {
        let mut value = 0u32;
        let mut cursor = from;
        while cursor < src.len() && cursor - from < max {
            let Some(digit) = (src.as_bytes()[cursor] as char).to_digit(16) else {
                break;
            };
            value = value * 16 + digit;
            cursor += 1;
        }
        (value, cursor)
    };
    match ch {
        'n' => (Some('\n'), false, after),
        't' => (Some('\t'), false, after),
        'r' => (Some('\r'), false, after),
        'a' => (Some('\u{7}'), false, after),
        'b' => (Some('\u{8}'), false, after),
        'e' | 'E' => (Some('\u{1b}'), false, after),
        'f' => (Some('\u{c}'), false, after),
        'v' => (Some('\u{b}'), false, after),
        '\\' | '\'' | '"' | '?' => (Some(ch), false, after),
        'x' => {
            let (value, cursor) = hex(after, 2);
            if cursor == after {
                (Some('\\'), false, start)
            } else if value == 0 {
                (None, true, cursor)
            } else {
                (char::from_u32(value), false, cursor)
            }
        }
        'u' | 'U' => {
            let (value, cursor) = hex(after, if ch == 'u' { 4 } else { 8 });
            if cursor == after {
                (Some('\\'), false, start)
            } else if value == 0 {
                (None, true, cursor)
            } else {
                (char::from_u32(value), false, cursor)
            }
        }
        '0'..='7' => {
            let mut value = 0u32;
            let mut cursor = start;
            while cursor < src.len() && cursor - start < 3 {
                let byte = src.as_bytes()[cursor];
                if !(b'0'..=b'7').contains(&byte) {
                    break;
                }
                value = value * 8 + u32::from(byte - b'0');
                cursor += 1;
            }
            if (value & 0xff) == 0 {
                (None, true, cursor)
            } else {
                (char::from_u32(value), false, cursor)
            }
        }
        'c' if src.as_bytes()[after..].starts_with(b"\\\\") => (Some('\u{1c}'), false, after + 2),
        'c' if after < src.len() && !matches!(src.as_bytes()[after], b'\'' | b'\\') => {
            let next = after + src[after..].chars().next().expect("non-empty").len_utf8();
            let control = src.as_bytes()[after] & 0x1f;
            if control == 0 {
                (None, true, next)
            } else {
                (char::from_u32(u32::from(control)), false, next)
            }
        }
        _ => (Some('\\'), false, start),
    }
}

fn next_shell_word(input: &str) -> Option<(&str, &str)> {
    let trimmed = input.trim_start_matches([' ', '\t']);
    if trimmed.is_empty() {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i..].starts_with(b"$'") {
            let (end, _) = scan_ansi_c_segment(trimmed, i + 2, None);
            i = end;
            continue;
        }
        match bytes[i] {
            b' ' | b'\t' | b';' | b'|' | b'&' | b'\n' | b'\r' | b'(' | b')' | b'{' | b'}' => {
                break;
            }
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    i += 1;
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 1 + trimmed[i + 1..].chars().next().map_or(1, char::len_utf8);
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += trimmed[i..].chars().next().map_or(1, char::len_utf8);
                    }
                }
            }
            b'\\' if i + 1 < bytes.len() => {
                i += 1 + trimmed[i + 1..].chars().next().map_or(1, char::len_utf8);
            }
            _ => i += trimmed[i..].chars().next().map_or(1, char::len_utf8),
        }
    }
    if i == 0 {
        return None;
    }
    Some((&trimmed[..i], &trimmed[i..]))
}

fn decode_program_prefix_before_nul(word: &str) -> (Option<String>, bool) {
    let mut out = String::new();
    let mut i = 0;
    let bytes = word.as_bytes();
    while i < bytes.len() {
        if bytes[i..].starts_with(b"$'") {
            let (end, saw_nul) = scan_ansi_c_segment(word, i + 2, Some(&mut out));
            if saw_nul {
                return (Some(out), true);
            }
            i = end;
            continue;
        }
        match bytes[i] {
            b'\'' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'\'' {
                    let ch = word[i..].chars().next().expect("non-empty");
                    if ch == '\0' {
                        return (Some(out), false);
                    }
                    out.push(ch);
                    i += ch.len_utf8();
                }
                if i < bytes.len() {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    match bytes[i] {
                        b'"' => {
                            i += 1;
                            break;
                        }
                        b'$' | b'`' => return (None, false),
                        b'\\' if i + 1 < bytes.len() => {
                            let next = word[i + 1..].chars().next().expect("non-empty");
                            if !matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                                out.push('\\');
                            }
                            if next != '\n' {
                                out.push(next);
                            }
                            i += 1 + next.len_utf8();
                        }
                        _ => {
                            let ch = word[i..].chars().next().expect("non-empty");
                            if ch == '\0' {
                                return (Some(out), false);
                            }
                            out.push(ch);
                            i += ch.len_utf8();
                        }
                    }
                }
            }
            b'$' | b'`' => return (None, false),
            b'\\' if i + 1 < bytes.len() => {
                let next = word[i + 1..].chars().next().expect("non-empty");
                out.push(next);
                i += 1 + next.len_utf8();
            }
            _ => {
                let ch = word[i..].chars().next().expect("non-empty");
                if ch == '\0' {
                    return (Some(out), false);
                }
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    (Some(out), false)
}

fn fragment_has_ansi_c_nul(fragment: &str) -> bool {
    let mut cursor = 0;
    while let Some(rel) = fragment[cursor..].find("$'") {
        let (end, saw_nul) = scan_ansi_c_segment(fragment, cursor + rel + 2, None);
        if saw_nul {
            return true;
        }
        cursor = end;
    }
    false
}

fn is_shell_assignment_prefix(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut chars = name.chars();
    matches!(chars.next(), Some(ch) if ch.is_ascii_alphabetic() || ch == '_')
        && chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
}

fn malformed_ansi_c_read_program(fragment: &str) -> Option<String> {
    let joined = joined_lines(fragment);
    if !fragment_has_ansi_c_nul(joined.as_ref()) {
        return None;
    }
    let mut rest = joined.as_ref();
    let mut in_env = false;
    let mut skip_env_val = false;
    while let Some((word, next)) = next_shell_word(rest) {
        rest = next;
        if skip_env_val {
            skip_env_val = false;
            continue;
        }
        if is_shell_assignment_prefix(word) {
            continue;
        }
        if in_env {
            if word == "--" {
                in_env = false;
                continue;
            }
            if matches!(
                word,
                "-u" | "--unset" | "-C" | "--chdir" | "-S" | "--split-string"
            ) {
                skip_env_val = true;
                continue;
            }
            if word.starts_with('-') {
                continue;
            }
            in_env = false;
        }
        let (prefix, saw_nul) = decode_program_prefix_before_nul(word);
        let prefix = prefix?;
        let cut = without_zsh_equals(&prefix);
        let named = cut.rsplit('/').next().unwrap_or(cut).to_ascii_lowercase();
        if !saw_nul && named == "env" {
            in_env = true;
            continue;
        }
        if !saw_nul
            && matches!(
                named.as_str(),
                "command" | "exec" | "time" | "nohup" | "nice"
            )
        {
            continue;
        }
        return READ_PROGRAMS.contains(&named.as_str()).then_some(named);
    }
    None
}

/// Whether the call holds a `$'…'` word (Reviewer, review #28425 item 2).
/// The shell decodes one by its version and locale (review #28408), and the
/// command facts keep the NUL of a NUL escape, which a program never gets,
/// and drop an escape for no character (past U+10FFFF, or a surrogate) that
/// bash and zsh pass on, so the word read may not be the word run (`make`'s
/// goal, npm's script or command): a run of one of [`READ_PROGRAMS`] with
/// one in its call or in the text it was found in is the judge's.
fn ansi_c_quoted(text: &str, execution: &mw_core::command_facts::Execution) -> bool {
    joined_lines(text).contains("$'") || joined_lines(&execution.scope_text).contains("$'")
}

/// The text with each backslash-newline pair taken out, as the shell joins
/// lines before it reads a word, so `$`, a backslash-newline and `'…'` is a
/// `$'…'` word (Reviewer f88766f6 item 2, review #28522). A pair inside quotes is
/// taken out too: the joined text only ever holds more `$'` than the text
/// (taking out a pair cannot part two characters that stand together), so
/// the reader errs toward the judge.
fn joined_lines(text: &str) -> std::borrow::Cow<'_, str> {
    if text.contains("\\\n") {
        std::borrow::Cow::Owned(text.replace("\\\n", ""))
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Words a call may hold, all of them and at least one, and only ask for the
/// tool's version or help: npm's, bun's (probed: f4-c3e-bun-probes.txt, no
/// project preload runs) and bunx's. An empty call is not one of them (Reviewer,
/// review #28425 item 1).
const NPM_INFO: &[&str] = &["--version", "-v", "--help", "-h"];
const BUN_INFO: &[&str] = &["--version", "-v", "--revision", "--help", "-h"];
const BUNX_INFO: &[&str] = &["--version", "-v", "--help", "-h"];

/// npm 11.17 commands and aliases that only read (the registry, the
/// installed tree or the config), matched exactly in the command's place:
/// `view` (`info`, `show`, `v`), `ls` (`list`), `ll` (`la`), `outdated`,
/// `search` (`find`, `s`, `se`), `explain` (`why`), `query`, `prefix`,
/// `root`, `whoami`, `ping`. Not `audit` (`audit fix` installs), `config` or
/// `help` (an editor, a browser or a man viewer), `version` (its lifecycle
/// scripts) or any abbreviation: those are the judge's.
const NPM_READS: &[&str] = &[
    "view", "info", "show", "v", "ls", "list", "ll", "la", "outdated", "search", "find", "s", "se",
    "explain", "why", "query", "prefix", "root", "whoami", "ping",
];

fn info_only(argv: &[String], info: &[&str]) -> bool {
    !argv.is_empty() && argv.iter().all(|word| info.contains(&word.as_str()))
}

/// npm commands that run `package.json` scripts, each with the command it
/// names. npm reads a camelCase word as kebab-case and takes any unique
/// prefix of a command or alias (probed, npm 11.17: `npm tes`, `npm run-s`,
/// `npm runScript`, `npm sto`, `npm rest`); here any prefix of two letters or
/// more counts, unique or not, so a word that only might be one goes to the
/// judge, never past it.
const NPM_SCRIPT_RUNS: &[(&str, &str)] = &[
    ("run-script", "run-script"),
    ("run", "run-script"),
    ("rum", "run-script"),
    ("urn", "run-script"),
    ("test", "test"),
    ("t", "test"),
    ("tst", "test"),
    ("start", "start"),
    ("stop", "stop"),
    ("restart", "restart"),
];

/// The command one of the words names, as npm reads a command word: any
/// word counts, so an option before the command cannot hide it.
fn npm_command(argv: &[String], commands: &[(&str, &'static str)]) -> Option<&'static str> {
    argv.iter().find_map(|word| {
        // npm: `c.replace(/([A-Z])/g, m => '-' + m.toLowerCase())`.
        let mut kebab = String::with_capacity(word.len());
        for ch in word.chars() {
            if ch.is_ascii_uppercase() {
                kebab.push('-');
                kebab.push(ch.to_ascii_lowercase());
            } else {
                kebab.push(ch);
            }
        }
        commands
            .iter()
            .find(|(name, _)| *name == kebab || (kebab.len() >= 2 && name.starts_with(&kebab)))
            .map(|(_, command)| *command)
    })
}

/// npm commands that install packages and so run the project's lifecycle
/// scripts (and `install-test`, its `test` script), with their aliases and
/// common misspellings, read as [`npm_command`] reads them (`npm upda`,
/// `npm install-t`).
const NPM_INSTALL_COMMANDS: &[(&str, &str)] = &[
    ("install", "install"),
    ("i", "install"),
    ("in", "install"),
    ("isnt", "install"),
    ("isnta", "install"),
    ("isntal", "install"),
    ("isntall", "install"),
    ("add", "install"),
    ("ci", "ci"),
    ("clean-install", "ci"),
    ("ic", "ci"),
    ("install-clean", "ci"),
    ("isntall-clean", "ci"),
    ("install-test", "install-test"),
    ("it", "install-test"),
    ("install-ci-test", "install-ci-test"),
    ("cit", "install-ci-test"),
    ("clean-install-test", "install-ci-test"),
    ("sit", "install-ci-test"),
    ("rebuild", "rebuild"),
    ("rb", "rebuild"),
    ("update", "update"),
    ("up", "update"),
    ("upgrade", "update"),
    ("udpate", "update"),
];

/// pnpm and yarn subcommands that install packages and so run the project's
/// lifecycle scripts. Any word counts, so an option before the subcommand
/// cannot hide it; a word that only looks like one goes to the judge, never
/// past it.
const PNPM_INSTALLS: &[&str] = &[
    "install",
    "i",
    "add",
    "update",
    "up",
    "upgrade",
    "rebuild",
    "rb",
    "install-test",
    "it",
];
const YARN_INSTALLS: &[&str] = &["install", "add", "upgrade", "up", "rebuild"];
/// A bare `yarn` installs, unless all it asks is its version or help.
const YARN_INFO: &[&str] = &["--version", "-v", "--help", "-h"];

fn installs(program: &str, argv: &[String]) -> bool {
    let any = |list: &[&str]| argv.iter().any(|word| list.contains(&word.as_str()));
    match program {
        "npm" => npm_command(argv, NPM_INSTALL_COMMANDS).is_some(),
        "pnpm" => any(PNPM_INSTALLS),
        "yarn" => {
            let bare = argv.iter().all(|word| word.starts_with('-'));
            let info_only =
                !argv.is_empty() && argv.iter().all(|word| YARN_INFO.contains(&word.as_str()));
            any(YARN_INSTALLS) || (bare && !info_only)
        }
        _ => false,
    }
}

#[cfg_attr(not(unix), allow(dead_code))]
pub(super) mod read {
    use std::collections::{HashMap, HashSet};
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use mw_core::command_ast::RedirectionKind;
    use mw_core::command_facts::syntax::{
        Budget, FactsCommand, FactsList, FactsListOp, FactsPipeline, FactsRedirection, FactsSimple,
        FactsWord, parse_tolerant,
    };
    use mw_core::command_facts::{
        Completeness, CompoundKind, Dialect, Execution, analyze, compound_words_may_assign,
        may_set_variables,
    };
    use mw_core::types::HeuristicVerdict;

    use super::super::configured::{
        BARE_SCRIPTS, Lead, MAKE, NODE, eligible, folder, make_args, moves, operands, plan,
        row_program, simple_at,
    };
    use super::Engine;

    /// One execution of a configured tool: Ok when it is proven inert.
    pub(super) fn execution(
        text: &str,
        execution: &Execution,
        root: Result<&Path, &str>,
        engine: Engine<'_>,
    ) -> Result<(), String> {
        // bun is an interpreter hop the command facts do not keep in this
        // folder (`exact_local_resolution` knows `node`, not `bun`), so no
        // file read here would be proof of what it runs: every bun run is
        // the judge's (probed: f4-bun-probes.txt).
        if matches!(execution.program.normalized.as_str(), "bun" | "bunx") {
            return Err("bun's runs are not read here".into());
        }
        let span = execution
            .root_span
            .ok_or("it runs inside another command")?;
        let parsed = parse_tolerant(text, &mut Budget::for_input(text.len()));
        if parsed.budget_exhausted || !parsed.gaps.is_empty() {
            return Err("the command is not read in full".into());
        }
        let simple =
            simple_at(&parsed.list, span.start).ok_or("the command is not read in full")?;
        if !eligible(execution, simple)
            || !simple
                .args
                .iter()
                .map(|word| &word.value)
                .eq(execution.argv.iter())
        {
            return Err(
                "it runs through a wrapper, with its own assignments or from expanded words".into(),
            );
        }
        nothing_writes_first(&parsed.list, simple)?;
        let program = simple
            .program
            .as_ref()
            .and_then(|word| row_program(&word.value))
            .ok_or("its program is named by a path")?;
        let plan = plan(program, &execution.argv)
            .ok_or("an option or operand this reader does not know")?;
        if plan.subdir.is_some() || plan.explicit_file.is_some() {
            return Err("an option that points the tool at another folder or file".into());
        }
        if moves(text, plan.moved_by) {
            return Err("the call sets a variable that moves its files".into());
        }
        let root = root.map_err(str::to_string)?;
        let (folder, assumed) =
            folder(&execution.cd_base, root).ok_or("the folder it runs in is not known")?;
        if assumed {
            return Err("it runs after a cd this reader does not follow".into());
        }
        match program {
            "make" | "gmake" => {
                // The job count is the option's, as `plan` reads it.
                let args = make_args(&execution.argv);
                let goals = operands(&args, &MAKE)
                    .ok_or("an option or variable assignment this reader does not read")?;
                make(&folder, &goals, engine)
            }
            // The lead `plan` reads decides which proof applies: an install
            // is never proven inert by a script's check, nor the reverse.
            _ => match &plan.lead {
                Lead::Install => {
                    let rest = execution.argv.get(1..).unwrap_or_default();
                    let words = operands(rest, &NODE)
                        .ok_or("an option or variable assignment this reader does not read")?;
                    node(&folder, &words)
                }
                Lead::Script { name, .. } => {
                    // The name read must be the name run: a word the shell
                    // expands or globs may match a decoy key (`npm run
                    // "$X"`, `npm run *` with a `"*"` script; Reviewer 8d92ddda
                    // item 3, review #28141 item 2).
                    if !simple
                        .args
                        .iter()
                        .all(|word| word.literal && super::plain_word(&word.value))
                    {
                        return Err("a word of the call is not plain text".into());
                    }
                    script(program, &folder, &execution.argv, name, engine)
                }
                Lead::None | Lead::Make(_) => Err("a command this reader does not read".into()),
            },
        }
    }

    /// Reviewer 8d92ddda item 6 (review #28141): the proof reads the files as
    /// they are before the call, so a part of the call that may change them
    /// first sends the run to the judge (`cp x Makefile && make`, `npm ci &&
    /// make`, `make | tee Makefile`, `make > Makefile`, `cp x package.json;
    /// npm install`). Every command before the run, beside it in its
    /// pipeline, in the background with it, or in a group or loop around it
    /// must be [`QUIET`]: a literal program word from the list (`printf`
    /// with a literal format first), no assignment, no word holding a
    /// substitution or an assigning expansion, no redirection writing
    /// anywhere but `/dev/null`, and no `for`, `select` or arithmetic
    /// command, which assign with no assignment word (review #28199,
    /// #28213), and nothing core's [`may_set_variables`] or
    /// [`compound_words_may_assign`] says may assign (zsh's numeric `printf`,
    /// a `[[ … ]]` arithmetic operand; review #28250). The run's own words
    /// and redirections are held to the same.
    /// What runs only after the run has surely ended (`make && cp app
    /// dist/`) is not read; a run that may still be running in the
    /// background is not surely ended (Reviewer ef66c36c item 1:
    /// `(make &) && cp x Makefile`, `make && true & cp x Makefile`).
    fn nothing_writes_first(list: &FactsList, run: &FactsSimple) -> Result<(), String> {
        let at = list.pipelines.iter().position(|pipeline| {
            pipeline
                .commands
                .iter()
                .any(|command| holds_run(command, run))
        });
        let ended = ends_in_list(list, run);
        for (index, pipeline) in list.pipelines.iter().enumerate() {
            let after = ended && at.is_some_and(|at| index > at);
            if !after {
                pipeline_quiet(pipeline, run)?;
            }
        }
        Ok(())
    }

    /// Whether the pipeline at `index` runs in the background: `&` (zsh's
    /// `&|` and `&!` too) ends the whole and-or list it is in, so the first
    /// operator after the pipeline that is not `&&` or `||`, or the list's
    /// trailing one, decides (`make && true &` backgrounds `make`).
    fn backgrounded(list: &FactsList, index: usize) -> bool {
        list.operators
            .iter()
            .skip(index)
            .find(|operator| !matches!(operator, FactsListOp::And | FactsListOp::Or))
            .or(list.trailing_operator.as_ref())
            == Some(&FactsListOp::Background)
    }

    /// Whether the run has surely ended when the list holding it returns:
    /// in this list and every list on the way down to the run (a subshell's,
    /// a group's, a loop's or an `if`'s body), the pipeline holding it is not
    /// in the background (`(make &)`, `{ make & }`, `(make & echo ok)`).
    fn ends_in_list(list: &FactsList, run: &FactsSimple) -> bool {
        list.pipelines.iter().enumerate().all(|(index, pipeline)| {
            let mut holding = pipeline
                .commands
                .iter()
                .filter(|command| holds_run(command, run))
                .peekable();
            holding.peek().is_none()
                || (!backgrounded(list, index)
                    && holding.all(|command| match command {
                        FactsCommand::Simple(_) => true,
                        FactsCommand::Compound(compound) => {
                            compound.bodies.iter().all(|body| ends_in_list(body, run))
                        }
                    }))
        })
    }

    /// Programs that write no file without a redirection, change no
    /// program lookup and run nothing else: `cd` (its folder is the run's
    /// own check), `echo`, `printf`, `true`, `:`, `pwd`, the tests `[`,
    /// `[[` and `test`, and readers a run's output is piped to. Each is
    /// also held to core's [`may_set_variables`] (a numeric `printf`
    /// conversion, an arithmetic test operand; review #28250).
    const QUIET: &[&str] = &[
        "cd", "echo", "printf", "true", ":", "pwd", "[", "[[", "test", "head", "tail", "grep",
        "wc", "cat",
    ];

    fn holds_run(command: &FactsCommand, run: &FactsSimple) -> bool {
        match command {
            FactsCommand::Simple(simple) => simple.span == run.span,
            FactsCommand::Compound(compound) => compound.bodies.iter().any(|body| {
                body.pipelines
                    .iter()
                    .flat_map(|pipeline| &pipeline.commands)
                    .any(|command| holds_run(command, run))
            }),
        }
    }

    fn pipeline_quiet(pipeline: &FactsPipeline, run: &FactsSimple) -> Result<(), String> {
        let first = || Err("another part of the call may change its files first".to_string());
        for command in &pipeline.commands {
            match command {
                FactsCommand::Simple(simple) if simple.span == run.span => {
                    if simple.program.iter().chain(&simple.args).any(expands)
                        || writes(&simple.redirections)
                        || simple.program.iter().chain(&simple.args).any(assigns)
                        || may_set_variables(command)
                    {
                        return Err(
                            "a word of the run runs a command, or its output is written to a file"
                                .into(),
                        );
                    }
                }
                FactsCommand::Simple(simple) => {
                    // The parser keeps `[` and `[[` as glob words, not
                    // literal ones; their raw text is the name.
                    let program = simple
                        .program
                        .as_ref()
                        .filter(|word| word.literal || matches!(word.raw.as_str(), "[" | "[["))
                        .map(|word| word.value.as_str());
                    let quiet = simple.assignments.is_empty()
                        && program.is_some_and(|program| QUIET.contains(&program))
                        && (program != Some("printf") || plain_format(&simple.args))
                        // `[` and `test` are commands: an operator may come
                        // from a variable (`[ "$O" HOME=0 ]` with `O=-t` in
                        // zsh, `[ $X ]` with `X='-v a[HOME=0]'` in bash;
                        // probed: f4-fix678e-probes.txt), so every word is
                        // literal. `[[` reads its operators as syntax.
                        && (!matches!(program, Some("[" | "test"))
                            || simple
                                .args
                                .iter()
                                .all(|word| word.literal || word.raw == "]"))
                        && !simple.args.iter().any(expands)
                        && !simple.args.iter().any(assigns)
                        && !may_set_variables(command)
                        && !writes(&simple.redirections);
                    if !quiet {
                        return first();
                    }
                }
                FactsCommand::Compound(compound) => {
                    // A function may be called by a quiet name; a coprocess
                    // runs beside the run.
                    if matches!(
                        compound.shape,
                        CompoundKind::FunctionDef | CompoundKind::Coproc
                    ) || assigns_by_shape(&compound.shape)
                        || compound.cut
                        || !compound.assignments.is_empty()
                        || compound.words.iter().any(expands)
                        || compound.words.iter().any(assigns)
                        || compound_words_may_assign(compound)
                        || writes(&compound.redirections)
                    {
                        return first();
                    }
                    for body in &compound.bodies {
                        for pipeline in &body.pipelines {
                            pipeline_quiet(pipeline, run)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// A word holding a command or process substitution, which runs first.
    /// Read from the raw text as well (Reviewer ef66c36c round 2; probed:
    /// f4-fix678f-probes.txt): bash and dash drop a backslash-newline
    /// between `$` and `(` (and bash between `<` or `>` and `(`) in a word,
    /// in double quotes, `${…}`, a redirection target and `[[ … ]]`, and run
    /// the substitution, which a parser that does not drop it records as
    /// text. Required, not a backstop (review #28359): it must not depend on
    /// the parser's version.
    fn expands(word: &FactsWord) -> bool {
        !word.expansions.is_empty() || continued_substitution(&word.raw)
    }

    /// Raw shell text with a backslash-newline that, once each is dropped,
    /// opens a substitution (`$(`, `<(`, `>(`) outside single quotes (and
    /// `$'…'`), where both shells keep the text as it is.
    fn continued_substitution(raw: &str) -> bool {
        if !raw.contains("\\\n") {
            return false;
        }
        let mut kept = String::with_capacity(raw.len());
        let (mut single, mut double) = (false, false);
        let mut chars = raw.chars().peekable();
        while let Some(ch) = chars.next() {
            if single {
                if ch == '\'' {
                    single = false;
                }
                continue;
            }
            match ch {
                '\\' if chars.peek() == Some(&'\n') => {
                    chars.next();
                }
                '\\' => {
                    // An escaped character is text; keep a marker so it
                    // never joins an opener.
                    chars.next();
                    kept.push(' ');
                }
                '\'' if !double => {
                    single = true;
                    // `$'…'` is ANSI-C quoting: its `$` opens nothing.
                    if kept.ends_with('$') {
                        kept.pop();
                    }
                }
                '"' => {
                    double = !double;
                    kept.push(' ');
                }
                _ => kept.push(ch),
            }
        }
        kept.contains("$(") || kept.contains("<(") || kept.contains(">(")
    }

    /// `printf -v NAME` sets a shell variable in bash and zsh, an exported
    /// one (`PATH`, `HOME`) reaching the run (review #28199): `printf` is
    /// quiet only with a literal format first, not starting with `-`.
    fn plain_format(args: &[FactsWord]) -> bool {
        args.first()
            .is_some_and(|first| first.literal && !first.value.starts_with('-'))
    }

    /// Compounds that assign with no assignment word (review #28213): `for
    /// NAME in …` and `select NAME in …` leave NAME set, `(( NAME=1 ))` and
    /// `for (( … ))` assign in arithmetic.
    fn assigns_by_shape(shape: &CompoundKind) -> bool {
        matches!(
            shape,
            CompoundKind::For | CompoundKind::Select | CompoundKind::Arith
        )
    }

    /// A word that may assign a variable as it expands (review #28199):
    /// `${NAME:=v}`, `${NAME=v}`, zsh's `${NAME::=v}`, `$((NAME=1))`,
    /// `$((NAME++))`, `$[NAME=1]`. Read from the raw text, so `echo $X=1`
    /// goes to the judge too; `echo "$HOME"` does not.
    fn assigns(word: &FactsWord) -> bool {
        assigning_text(&word.raw)
    }

    /// Read after removing each backslash-newline, which both shells drop
    /// first (`$(\<newline>(HOME++))` is `$((HOME++))`; Reviewer ef66c36c item 3).
    fn assigning_text(text: &str) -> bool {
        let text = text.replace("\\\n", "");
        text.contains('$') && (text.contains('=') || text.contains("((") || text.contains("$["))
    }

    /// A redirection that may write a file: any write kind, `>&word` with a
    /// word that is not a descriptor, an unquoted here-document running a
    /// substitution, or a target that expands; `/dev/null` aside.
    fn writes(redirections: &[FactsRedirection]) -> bool {
        redirections.iter().any(|redirection| {
            let target = &redirection.target;
            let null = target.literal && target.value == "/dev/null";
            let kind = match redirection.kind {
                RedirectionKind::Output
                | RedirectionKind::Append
                | RedirectionKind::ReadWrite
                | RedirectionKind::Clobber
                | RedirectionKind::CombinedOutput
                | RedirectionKind::CombinedAppend => !null,
                RedirectionKind::DuplicateOutput => {
                    !(target.literal
                        && (target.value == "-"
                            || (!target.value.is_empty()
                                && target.value.chars().all(|ch| ch.is_ascii_digit()))))
                        && !null
                }
                _ => false,
            };
            kind || expands(target)
                || assigns(target)
                || redirection.heredoc.as_ref().is_some_and(|heredoc| {
                    !heredoc.substitutions.is_empty()
                        || (!heredoc.quoted
                            && (assigning_text(&heredoc.body)
                                || heredoc.body.replace("\\\n", "").contains("$(")))
                })
        })
    }

    // --- npm, pnpm, yarn -----------------------------------------------------

    /// Root scripts an install runs: npm's, pnpm's and yarn's lifecycle.
    pub(in crate::judge_files) const LIFECYCLE: &[&str] = &[
        "preinstall",
        "install",
        "postinstall",
        "prepare",
        "preprepare",
        "postprepare",
        "prepublish",
        "dependencies",
        "pnpm:devPreinstall",
    ];
    /// Project files that change what an install runs.
    /// pnpm 11 loads `.pnpmfile.mjs` (by `import()`, so its top-level code
    /// runs) on every command, `pnpm test` included, then `.pnpmfile.cjs`;
    /// `pnpmfile.js` is pre-6 pnpm's name (review #27989).
    const NODE_CONFIG: &[&str] = &[
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".pnpmfile.mjs",
        ".pnpmfile.cjs",
        "pnpmfile.js",
        "pnpm-workspace.yaml",
        "binding.gyp",
    ];
    /// User config npm, pnpm and yarn read whatever the project's folder,
    /// by name in the home folder (review #27989): a `script-shell` there
    /// swaps the shell a script runs in.
    const USER_CONFIG: &[&str] = &[
        ".npmrc",
        ".yarnrc",
        ".yarnrc.yml",
        ".config/pnpm/rc",
        ".config/pnpm/config.yaml",
        ".config/pnpm/auth.ini",
        "Library/Preferences/pnpm/rc",
        "Library/Preferences/pnpm/config.yaml",
        "Library/Preferences/pnpm/auth.ini",
    ];
    /// pnpm 11's files in its config folder: `rc`, `config.yaml`
    /// (`script-shell`, `global-pnpmfile`) and `auth.ini` (Reviewer 8d92ddda
    /// item 5, review #28141).
    const PNPM_USER_FILES: &[&str] = &["rc", "config.yaml", "auth.ini"];

    /// Yarn's Plug'n'Play files: under them a run puts a folder of every
    /// dependency's programs first on `PATH` (review #27918 item 3).
    const PNP: &[&str] = &[".pnp.cjs", ".pnp.js", ".pnp.loader.mjs"];

    fn node(folder: &Path, words: &[&str]) -> Result<(), String> {
        let manifest = manifest(folder)?;
        manifest_refusal(&manifest)?;
        package_manager(&manifest)?;
        project_config(folder)?;
        // The words after the subcommand: plain registry names only.
        if words.iter().any(|word| !registry_name(word)) {
            return Err("an operand that is not a plain registry package name".into());
        }
        Ok(())
    }

    /// The folder's `package.json`: a plain file of at most 1 MiB holding a
    /// JSON object.
    fn manifest(folder: &Path) -> Result<serde_json::Map<String, serde_json::Value>, String> {
        let path = folder.join("package.json");
        if std::fs::symlink_metadata(&path).is_err() {
            return Err("there is no package.json here".into());
        }
        let (_, _, bytes) = super::super::pinned_fs::read_bytes_pinned(&path, 1024 * 1024, false)
            .ok_or("package.json is not a plain file this reader reads")?;
        let manifest: serde_json::Value =
            serde_json::from_slice(&bytes).map_err(|_| "package.json is not read")?;
        match manifest {
            serde_json::Value::Object(map) => Ok(map),
            _ => Err("package.json is not an object".into()),
        }
    }

    /// A file that changes what npm, pnpm or yarn runs, in the folder or any
    /// folder above it: yarn merges every `.yarnrc.yml` up the tree (and
    /// `yarnPath` or `plugins` there run project code for every command),
    /// pnpm reads a workspace root's `.npmrc` (review #27918 item 3). A
    /// `~/.npmrc` above the project sends its runs to the judge too.
    fn project_config(folder: &Path) -> Result<(), String> {
        let home = super::super::configured::table_home(super::super::home_dir().as_deref());
        // folder() already canonicalized the checkout. Compare in the same
        // namespace even if the configured home is reached through a symlink.
        let physical_home = home.as_deref().and_then(|path| path.canonicalize().ok());
        for (levels, dir) in folder.ancestors().enumerate() {
            if let Some(name) = NODE_CONFIG
                .iter()
                .chain(PNP)
                .find(|name| std::fs::symlink_metadata(dir.join(name)).is_ok())
            {
                let location = match levels {
                    0 => "the project".to_string(),
                    _ if Some(dir) == physical_home.as_deref() => "the home folder".to_string(),
                    1 => "the folder 1 level above the project".to_string(),
                    n => format!("the folder {n} levels above the project"),
                };
                return Err(config_presence(&location, name));
            }
        }
        // The home folder the judge's file reads use: none in unit tests
        // unless one is set, so this machine's own files change no result.
        // npm and pnpm still read the user's config when this proxy is not
        // told the home folder: a run it cannot read is the judge's (Reviewer
        // #28037). No unit row reaches this: tests have no home unless set.
        #[cfg(not(test))]
        if home.is_none() {
            return Err("the home folder is not known".into());
        }
        if let Some(home) = &home {
            for name in USER_CONFIG {
                if std::fs::symlink_metadata(home.join(name)).is_ok() {
                    return Err(config_presence("the home folder", name));
                }
            }
        }
        if let Some(config) = xdg_config_home(home.as_deref())
            && let Some(name) = PNPM_USER_FILES
                .iter()
                .find(|name| std::fs::symlink_metadata(config.join("pnpm").join(name)).is_ok())
        {
            return Err(config_presence(
                "the user's config folder",
                &format!("pnpm/{name}"),
            ));
        }
        Ok(())
    }

    fn config_presence(location: &str, name: &str) -> String {
        format!("{location} has {name} (presence only; contents not inspected)")
    }

    /// `$XDG_CONFIG_HOME`, where pnpm reads `pnpm/rc`; in unit tests a fixed
    /// folder in the test's home, never this machine's environment.
    fn xdg_config_home(home: Option<&Path>) -> Option<std::path::PathBuf> {
        #[cfg(test)]
        {
            home.map(|home| home.join("xdg-config-for-test"))
        }
        #[cfg(not(test))]
        {
            let _ = home;
            std::env::var_os("XDG_CONFIG_HOME")
                .filter(|value| !value.is_empty())
                .map(std::path::PathBuf::from)
        }
    }

    /// `packageManager` and `devEngines.packageManager` make corepack or pnpm
    /// 11 (`switchCliVersion`) fetch and run the version they name. An
    /// official release by its version is the stated limit; anything else (a
    /// URL, a tag, another tool) goes to the judge (review #27989).
    fn package_manager(
        manifest: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        if let Some(value) = manifest.get("packageManager")
            && !value.as_str().is_some_and(release_spec)
        {
            return Err("package.json's packageManager is not a plain release".into());
        }
        if let Some(engines) = manifest.get("devEngines") {
            let Some(engines) = engines.as_object() else {
                return Err("package.json's devEngines is not a map".into());
            };
            if let Some(value) = engines.get("packageManager") {
                let entries: Vec<&serde_json::Value> = match value {
                    serde_json::Value::Array(list) => list.iter().collect(),
                    other => vec![other],
                };
                let plain = |entry: &&serde_json::Value| {
                    entry.as_object().is_some_and(|entry| {
                        entry
                            .get("name")
                            .and_then(serde_json::Value::as_str)
                            .is_some_and(|name| matches!(name, "npm" | "pnpm" | "yarn"))
                            && entry.get("version").is_none_or(|version| {
                                version
                                    .as_str()
                                    .is_some_and(|version| !version.contains([':', '/', '\\']))
                            })
                    })
                };
                if !entries.iter().all(plain) {
                    return Err(
                        "package.json's devEngines.packageManager is not a plain release".into(),
                    );
                }
            }
        }
        Ok(())
    }

    /// `npm|pnpm|yarn@<major>.<minor>.<patch>[-<pre>][+<hash>]`, as corepack
    /// names an official release.
    fn release_spec(spec: &str) -> bool {
        let Some((name, version)) = spec.split_once('@') else {
            return false;
        };
        let (version, hash) = match version.split_once('+') {
            Some((version, hash)) => (version, Some(hash)),
            None => (version, None),
        };
        let (core, pre) = match version.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (version, None),
        };
        let parts: Vec<&str> = core.split('.').collect();
        matches!(name, "npm" | "pnpm" | "yarn")
            && parts.len() == 3
            && parts
                .iter()
                .all(|part| !part.is_empty() && part.chars().all(|ch| ch.is_ascii_digit()))
            && pre.is_none_or(|pre| {
                !pre.is_empty()
                    && pre
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-'))
            })
            && hash.is_none_or(|hash| {
                !hash.is_empty()
                    && hash
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '.')
            })
    }

    /// npm and pnpm script runs a skip may take: the call's words exactly
    /// the run (review #27918 item 2). npm reads options and pnpm forwards
    /// them to the script (probed: f4-c3-node-probes.txt), and either may
    /// pick another package (`--prefix`, `-C`, `--filter`, `-w`).
    const NPM_RUN: &[&str] = &["run", "run-script", "rum", "urn"];
    const PNPM_RUN: &[&str] = &["run"];
    const OWN_NAME: &[&str] = &["test", "t", "tst", "start", "stop"];

    /// A script run, proven inert: npm or pnpm, the call exactly the run,
    /// no tool config here or above, the named script in `package.json`,
    /// and it and its `pre`/`post` scripts (both tools run them; probed)
    /// each a shell line read as a recipe line is, with no program in a
    /// `node_modules/.bin` the run puts first on `PATH`. A missing script
    /// goes to the judge: `npm start` then runs `node server.js` (probed).
    fn script(
        program: &str,
        folder: &Path,
        argv: &[String],
        name: &str,
        engine: Engine<'_>,
    ) -> Result<(), String> {
        if program == "yarn" {
            return Err("yarn's script runs are not read here".into());
        }
        let run = if program == "npm" { NPM_RUN } else { PNPM_RUN };
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let exact = match words.as_slice() {
            [sub, script] => run.contains(sub) && !script.starts_with('-'),
            [sub] => OWN_NAME.contains(sub) || (program == "pnpm" && BARE_SCRIPTS.contains(sub)),
            _ => false,
        };
        if !exact {
            return Err("the call has options or words besides the script's name".into());
        }
        project_config(folder)?;
        let manifest = manifest(folder)?;
        package_manager(&manifest)?;
        // pnpm 11's `verify-deps-before-run` (default `install`) installs
        // first when the dependencies are not up to date, lifecycle scripts
        // and all (probed, pnpm 11.6: f4-c3c-probes.txt), so a pnpm run
        // passes the install's own proof too (Reviewer 8d92ddda item 1).
        if program == "pnpm" {
            manifest_refusal(&manifest).map_err(|why| format!("pnpm may install first: {why}"))?;
        }
        let Some(serde_json::Value::Object(scripts)) = manifest.get("scripts") else {
            return Err("package.json has no scripts map".into());
        };
        if !scripts.contains_key(name) {
            return Err("package.json has no script by the name the call runs".into());
        }
        let mut bodies = Vec::new();
        for hook in [
            format!("pre{name}"),
            name.to_string(),
            format!("post{name}"),
        ] {
            if let Some(body) = scripts.get(&hook) {
                bodies.push(body.as_str().ok_or("a script is not text")?);
            }
        }
        for body in &bodies {
            let programs =
                shell_line(body, folder, engine).map_err(|why| format!("a script {why}"))?;
            for program in programs {
                not_shadowed(folder, &program)?;
            }
        }
        for (at, body) in bodies.iter().enumerate() {
            // The proof reads the files before the run; a script that
            // writes, with anything of the run after it, may plant a program
            // in `node_modules/.bin` or change what the rest reads (Reviewer
            // 8d92ddda item 6, review #28141 item 5).
            let (writes, commands) = body_writes(body);
            if writes && (at + 1 < bodies.len() || commands > 1) {
                return Err(
                    "a script may change files before the rest of the run reads them".into(),
                );
            }
        }
        Ok(())
    }

    /// Programs of [`INERT_PROGRAMS`] that write no file of their own.
    const READERS: &[&str] = &["echo", "printf", "true", "false", ":", "test", "[", "cat"];

    /// Whether a script body (already read by [`shell_line`]) writes a file,
    /// by a program that writes or a redirection to anything but `/dev/null`,
    /// and how many commands it runs.
    fn body_writes(body: &str) -> (bool, usize) {
        let facts = analyze(Dialect::PosixShell, body.trim());
        let writes = facts
            .executions
            .iter()
            .any(|execution| !READERS.contains(&execution.program.normalized.as_str()))
            || facts
                .derived
                .write_redirects
                .iter()
                .any(|redirect| !(redirect.literal && redirect.target_value == "/dev/null"));
        (writes, facts.executions.len())
    }

    /// npm and pnpm put `node_modules/.bin` of the folder and of each folder
    /// above it first on a script's `PATH` (probed): a program there runs in
    /// place of the one read. The word as written must be the program's
    /// plain name (no quotes, escapes or capitals), so the lookup is exact.
    fn not_shadowed(folder: &Path, word: &str) -> Result<(), String> {
        let plain = !word.is_empty()
            && word.chars().all(|ch| {
                ch.is_ascii_lowercase()
                    || ch.is_ascii_digit()
                    || matches!(ch, '+' | '-' | '[' | ':')
            });
        if !plain {
            return Err("a script names a program in quotes, escapes or capitals".into());
        }
        for dir in folder.ancestors() {
            if std::fs::symlink_metadata(dir.join("node_modules").join(".bin").join(word)).is_ok() {
                return Err(format!(
                    "a script runs `{word}`, which a node_modules/.bin folder holds"
                ));
            }
        }
        Ok(())
    }

    /// What in `package.json` itself makes an install run code this reader
    /// does not show as inert; the install lead says `none` only when this
    /// passes (Reviewer f110f624, #27635).
    pub(in crate::judge_files) fn manifest_refusal(
        manifest: &serde_json::Map<String, serde_json::Value>,
    ) -> Result<(), String> {
        match manifest.get("scripts") {
            None => {}
            Some(serde_json::Value::Object(scripts)) => {
                if let Some(name) = LIFECYCLE.iter().find(|name| scripts.contains_key(**name)) {
                    return Err(format!("package.json has a `{name}` script"));
                }
            }
            Some(_) => return Err("package.json's scripts are not an object".into()),
        }
        if manifest.contains_key("workspaces") {
            return Err("package.json has workspaces".into());
        }
        if manifest
            .get("gypfile")
            .is_some_and(|value| value != &serde_json::Value::Bool(false))
        {
            return Err("package.json builds a native addon".into());
        }
        // review #27351: a package taken from outside the registry is built
        // by the install, its own lifecycle scripts with it.
        for key in DEPENDENCY_MAPS {
            if manifest.get(*key).is_some_and(|map| !registry_specs(map)) {
                return Err(format!(
                    "package.json's {key} take a package from outside the registry, or are not read"
                ));
            }
        }
        match manifest.get("pnpm") {
            None => {}
            Some(serde_json::Value::Object(pnpm)) => {
                if let Some(key) = PNPM_CODE.iter().find(|key| pnpm.contains_key(**key)) {
                    return Err(format!("package.json's pnpm settings have {key}"));
                }
                if pnpm
                    .get("overrides")
                    .is_some_and(|map| !registry_specs(map))
                {
                    return Err(
                        "package.json's pnpm overrides take a package from outside the registry, or are not read"
                            .into(),
                    );
                }
            }
            Some(_) => return Err("package.json's pnpm settings are not an object".into()),
        }
        Ok(())
    }

    /// The maps an install takes packages from, by spec.
    pub(in crate::judge_files) const DEPENDENCY_MAPS: &[&str] = &[
        "dependencies",
        "devDependencies",
        "optionalDependencies",
        "peerDependencies",
        "overrides",
        "resolutions",
    ];
    /// pnpm settings that change a dependency's code or its dependencies.
    pub(in crate::judge_files) const PNPM_CODE: &[&str] =
        &["patchedDependencies", "packageExtensions"];

    /// A map whose every spec, nested override maps included, is a registry
    /// range or dist-tag; anything else (a list, a number, deeper than 8
    /// levels) is not read.
    pub(in crate::judge_files) fn registry_specs(map: &serde_json::Value) -> bool {
        fn leaves(value: &serde_json::Value, depth: usize) -> bool {
            match value {
                serde_json::Value::String(spec) => registry_spec(spec),
                serde_json::Value::Object(map) if depth < 8 => {
                    map.values().all(|value| leaves(value, depth + 1))
                }
                _ => false,
            }
        }
        map.is_object() && leaves(map, 0)
    }

    /// A semver range or dist-tag, from `[0-9A-Za-z.\-^~<>=*| ]` only (Reviewer
    /// #27351): no `file:`, `link:`, `portal:`, `workspace:`, `patch:` or
    /// `npm:` spec, no git, URL, path or `user/repo`. Nor a spec npm reads as
    /// a file although its characters pass: one starting with `.` (`..`) or
    /// naming a tarball.
    pub(in crate::judge_files) fn registry_spec(spec: &str) -> bool {
        let lower = spec.trim().to_ascii_lowercase();
        spec.chars().all(|ch| {
            ch.is_ascii_alphanumeric()
                || matches!(
                    ch,
                    '.' | '-' | '^' | '~' | '<' | '>' | '=' | '*' | '|' | ' '
                )
        }) && !lower.starts_with('.')
            && ![".tgz", ".tar", ".tar.gz"]
                .iter()
                .any(|suffix| lower.ends_with(suffix))
    }

    /// `name`, `@scope/name`, either with `@version`: no path, URL, alias,
    /// git or file spec, and not a word npm reads as a tarball file by its
    /// ending (Reviewer 14fedb0c, #27415: `npm install x.tgz`), as in a manifest.
    fn registry_name(word: &str) -> bool {
        let lower = word.to_ascii_lowercase();
        if [".tgz", ".tar", ".tar.gz"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
        {
            return false;
        }
        let (scope, rest) = match word.strip_prefix('@') {
            Some(scoped) => match scoped.split_once('/') {
                Some((scope, rest)) => (Some(scope), rest),
                None => return false,
            },
            None => (None, word),
        };
        let (name, version) = match rest.split_once('@') {
            Some((name, version)) => (name, Some(version)),
            None => (rest, None),
        };
        let part = |text: &str| {
            text.chars()
                .next()
                .is_some_and(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit())
                && text.chars().all(|ch| {
                    ch.is_ascii_lowercase()
                        || ch.is_ascii_digit()
                        || matches!(ch, '-' | '.' | '_' | '~')
                })
        };
        // The version by the manifest's own rule (Reviewer 71ad19ad item 2): npm
        // reads `left-pad@.` or `left-pad@..` as a folder and builds it, its
        // `prepare` script with it, and trims the spec first.
        scope.is_none_or(part)
            && part(name)
            && version.is_none_or(|version| !version.trim().is_empty() && registry_spec(version))
    }

    // --- make: which file --------------------------------------------------

    const MAKEFILE_NAMES: [&str; 4] = ["GNUmakefile", "makefile", "Makefile", "BSDmakefile"];
    const MAKEFILE_MAX: u64 = 4 * 1024 * 1024;
    /// GNU make's default suffixes: a `Makefile.<suffix>` beside the makefile
    /// can remake it through a built-in rule before anything else runs.
    const SUFFIXES: &[&str] = &[
        "out", "a", "ln", "o", "c", "cc", "C", "cpp", "p", "f", "F", "m", "r", "y", "l", "ym",
        "yl", "s", "S", "mod", "sym", "def", "h", "info", "dvi", "tex", "texinfo", "texi",
        "txinfo", "w", "ch", "web", "sh", "elc", "el",
    ];

    fn make(folder: &Path, goals: &[&str], engine: Engine<'_>) -> Result<(), String> {
        #[cfg(unix)]
        let name = {
            let mut found: Vec<(&str, u64, u64)> = Vec::new();
            for name in MAKEFILE_NAMES {
                if let Ok(meta) = std::fs::symlink_metadata(folder.join(name))
                    && !found
                        .iter()
                        .any(|(_, dev, ino)| *dev == meta.dev() && *ino == meta.ino())
                {
                    found.push((name, meta.dev(), meta.ino()));
                }
            }
            match found.as_slice() {
                [] => return Err("there is no makefile here".into()),
                [(name, ..)] => *name,
                _ => return Err("more than one makefile name is here".into()),
            }
        };
        #[cfg(not(unix))]
        let name = {
            let mut found: Vec<(&str, std::path::PathBuf)> = Vec::new();
            for name in MAKEFILE_NAMES {
                let candidate = folder.join(name);
                if std::fs::symlink_metadata(&candidate).is_ok() {
                    let key = candidate.canonicalize().unwrap_or(candidate);
                    if !found.iter().any(|(_, seen)| *seen == key) {
                        found.push((name, key));
                    }
                }
            }
            match found.as_slice() {
                [] => return Err("there is no makefile here".into()),
                [(name, ..)] => *name,
                _ => return Err("more than one makefile name is here".into()),
            }
        };
        let path = folder.join(name);
        let (_, _, bytes) = super::super::pinned_fs::read_bytes_pinned(&path, MAKEFILE_MAX, false)
            .ok_or("the makefile is not a plain file this reader reads")?;
        remakers(folder)?;
        let text = String::from_utf8(bytes).map_err(|_| "the makefile is not UTF-8 text")?;
        let file = parse(&text)?;
        if MAKEFILE_NAMES
            .iter()
            .any(|name| file.rules.contains_key(*name))
        {
            return Err("a rule remakes the makefile".into());
        }
        let goals: Vec<String> = if goals.is_empty() {
            vec![
                file.default_goal
                    .clone()
                    .ok_or("the makefile has no default target")?,
            ]
        } else {
            goals.iter().map(|goal| goal.to_string()).collect()
        };
        for goal in &goals {
            name_read(goal)?;
        }
        walk(&file, &goals, folder, engine)
    }

    /// A file or folder make may remake the makefile from: `RCS`, `SCCS`,
    /// `<makefile>,v`, `s.<makefile>`, `<makefile>.<default suffix>`.
    fn remakers(folder: &Path) -> Result<(), String> {
        let entries = std::fs::read_dir(folder).map_err(|_| "the folder is not listed")?;
        for (count, entry) in entries.enumerate() {
            if count > 20_000 {
                return Err("the folder is too large to list".into());
            }
            let entry = entry.map_err(|_| "the folder is not listed")?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let remakes = name == "RCS"
                || name == "SCCS"
                || MAKEFILE_NAMES.iter().any(|mk| {
                    name == format!("{mk},v")
                        || name == format!("s.{mk}")
                        || name
                            .strip_prefix(mk)
                            .and_then(|rest| rest.strip_prefix('.'))
                            .is_some_and(|suffix| SUFFIXES.contains(&suffix))
                });
            if remakes {
                return Err("a file here may remake the makefile".into());
            }
        }
        Ok(())
    }

    // --- make: the file ----------------------------------------------------

    #[derive(Clone)]
    enum Var {
        Recursive(String),
        Simple(String),
    }

    #[derive(Default)]
    struct Rule {
        prereqs: Vec<String>,
        recipe: Vec<String>,
        /// The rule line its recipe came from: a second one is refused.
        recipe_line: Option<usize>,
    }

    #[derive(Default)]
    struct Makefile {
        vars: HashMap<String, Var>,
        rules: HashMap<String, Rule>,
        phony: HashSet<String>,
        default_goal: Option<String>,
    }

    const DIRECTIVES: &[&str] = &[
        "include", "-include", "sinclude", "define", "endef", "export", "unexport", "override",
        "private", "vpath", "ifeq", "ifneq", "ifdef", "ifndef", "else", "endif", "undefine",
        "load", "-load",
    ];
    /// Special targets that change nothing a recipe runs.
    const INERT_SPECIAL: &[&str] = &[
        ".SILENT",
        ".NOTPARALLEL",
        ".DELETE_ON_ERROR",
        ".PRECIOUS",
        ".SECONDARY",
        ".INTERMEDIATE",
        ".NOTINTERMEDIATE",
        ".IGNORE",
    ];
    /// Variables make itself reads, and environment variables a recipe's
    /// shell, loader or compiler reads: make exports a variable that came
    /// from the environment with the file's value.
    const SPECIAL_VARS: &[&str] = &[
        "SHELL",
        "MAKESHELL",
        "MAKEFLAGS",
        "MFLAGS",
        "GNUMAKEFLAGS",
        "MAKEFILES",
        "MAKE",
        "MAKECMDGOALS",
        "MAKELEVEL",
        "MAKEOVERRIDES",
        "VPATH",
        "GPATH",
        "CURDIR",
        "SUFFIXES",
        "PATH",
        "HOME",
        "IFS",
        "ENV",
        "BASH_ENV",
        "CDPATH",
        "PS4",
        "SHELLOPTS",
        "BASHOPTS",
        "TMPDIR",
        "GCC_EXEC_PREFIX",
        "COMPILER_PATH",
        "LIBRARY_PATH",
        "CPATH",
        "C_INCLUDE_PATH",
        "CPLUS_INCLUDE_PATH",
        "OBJC_INCLUDE_PATH",
        "DEPENDENCIES_OUTPUT",
        "SUNPRO_DEPENDENCIES",
    ];
    const SPECIAL_PREFIXES: &[&str] = &["LD_", "DYLD_", "BASH_FUNC_", "GCC_", "CCC_", "CLANG_"];

    /// Why this reader would not read a makefile with this text in full, for
    /// the lead's note (its reasons name only checked names); None when it
    /// reads it.
    pub(in crate::judge_files) fn makefile_refusal(text: &str) -> Option<String> {
        parse(text).err()
    }

    fn parse(text: &str) -> Result<Makefile, String> {
        // Bug 14: normalize Windows CRLF (`\r\n` -> `\n`) while still
        // failing closed on stray carriage returns or NUL bytes.
        let normalized = text.replace("\r\n", "\n");
        if normalized.contains(['\r', '\0']) {
            return Err("the makefile has a carriage return or NUL byte".into());
        }
        let mut file = Makefile::default();
        // The ordinary targets of the last rule line, and its index.
        let mut current: Option<(Vec<String>, usize)> = None;
        let mut lines = normalized.split('\n');
        let mut index = 0usize;
        while let Some(first) = lines.next() {
            index += 1;
            if let Some(recipe) = first.strip_prefix('\t') {
                let Some((targets, rule_line)) = &current else {
                    return Err("a recipe line is outside any rule".into());
                };
                if continues(recipe) {
                    return Err("a recipe line continues onto the next line".into());
                }
                add_recipe(&mut file, targets, *rule_line, recipe)?;
                continue;
            }
            // Outside a recipe, backslash-newline and the whitespace around
            // it read as one space; a comment continues the same way.
            let mut line = first.to_string();
            while continues(&line) {
                line.pop();
                let Some(next) = lines.next() else {
                    break;
                };
                index += 1;
                line = format!("{} {}", line.trim_end(), next.trim_start());
            }
            let line = strip_comment(&line)?.trim();
            if line.is_empty() {
                // A blank or comment line keeps the recipe going.
                continue;
            }
            current = None;
            let word = line.split_whitespace().next().unwrap_or_default();
            if let Some(directive) = DIRECTIVES.iter().find(|directive| **directive == word) {
                return Err(format!("the makefile uses `{directive}`"));
            }
            let Some(at) = separator(line) else {
                return Err("a makefile line is neither a rule nor a variable".into());
            };
            let after = &line[at..];
            if after.starts_with('=') {
                let head = &line[..at];
                let (name, op) = if let Some(name) = head.strip_suffix('+') {
                    (name, "+=")
                } else if head.ends_with('?') {
                    return Err("a `?=` variable takes the environment's value".into());
                } else if head.ends_with('!') {
                    return Err("a `!=` variable runs a shell command".into());
                } else {
                    (head, "=")
                };
                assign(&mut file, name.trim(), op, line[at + 1..].trim_start())?;
            } else if after.starts_with(":::=") {
                return Err("a `:::=` variable".into());
            } else if let Some(value) = after
                .strip_prefix("::=")
                .or_else(|| after.strip_prefix(":="))
            {
                assign(&mut file, line[..at].trim(), ":=", value.trim_start())?;
            } else if after.starts_with("::") {
                return Err("a double-colon rule".into());
            } else {
                current = rule(&mut file, &line[..at], &line[at + 1..], index)?;
            }
        }
        Ok(file)
    }

    /// An odd run of backslashes at the end continues the line.
    fn continues(line: &str) -> bool {
        line.bytes().rev().take_while(|byte| *byte == b'\\').count() % 2 == 1
    }

    fn strip_comment(line: &str) -> Result<&str, String> {
        match line.find('#') {
            Some(at) if line[..at].ends_with('\\') => Err("an escaped `#` in the makefile".into()),
            // Make or the shell may read it: which one cuts is not proven here.
            Some(at) if line[..at].contains(';') => {
                Err("a `#` on a line with an inline recipe".into())
            }
            Some(at) => Ok(&line[..at]),
            None => Ok(line),
        }
    }

    /// The first `:` or `=` outside a `$(…)`/`${…}` reference.
    fn separator(line: &str) -> Option<usize> {
        let bytes = line.as_bytes();
        let mut depth = 0usize;
        let mut at = 0;
        while at < bytes.len() {
            match bytes[at] {
                b'$' if bytes.get(at + 1) == Some(&b'$') => at += 1,
                b'$' if matches!(bytes.get(at + 1), Some(b'(' | b'{')) => {
                    depth += 1;
                    at += 1;
                }
                b')' | b'}' if depth > 0 => depth -= 1,
                b':' | b'=' if depth == 0 => return Some(at),
                _ => {}
            }
            at += 1;
        }
        None
    }

    fn var_name(name: &str) -> bool {
        name.chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
    }

    fn assign(file: &mut Makefile, name: &str, op: &str, value: &str) -> Result<(), String> {
        if !var_name(name) {
            return Err("a variable name this reader does not read".into());
        }
        if SPECIAL_VARS.contains(&name)
            || SPECIAL_PREFIXES
                .iter()
                .any(|prefix| name.starts_with(prefix))
        {
            return Err(format!("the makefile sets `{name}`"));
        }
        let var = match (op, file.vars.get(name)) {
            ("=", _) | ("+=", None) => Var::Recursive(value.to_string()),
            (":=", _) => Var::Simple(expand(value, file, None, 0)?),
            ("+=", Some(Var::Recursive(old))) => Var::Recursive(format!("{old} {value}")),
            ("+=", Some(Var::Simple(old))) => {
                Var::Simple(format!("{old} {}", expand(value, file, None, 0)?))
            }
            _ => return Err("a variable this reader does not read".into()),
        };
        file.vars.insert(name.to_string(), var);
        Ok(())
    }

    /// A rule line: its ordinary targets, for the recipe lines after it.
    fn rule(
        file: &mut Makefile,
        targets: &str,
        rest: &str,
        index: usize,
    ) -> Result<Option<(Vec<String>, usize)>, String> {
        if targets.trim_end().ends_with('&') {
            return Err("a grouped-target rule".into());
        }
        let (prereqs, inline) = match rest.split_once(';') {
            Some((prereqs, recipe)) => (prereqs, Some(recipe)),
            None => (rest, None),
        };
        if prereqs.contains('=') {
            return Err("a target-specific variable".into());
        }
        if prereqs.contains(':') {
            return Err("a static pattern rule".into());
        }
        let targets: Vec<String> = expand(targets, file, None, 0)?
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let prereqs: Vec<String> = expand(prereqs, file, None, 0)?
            .split_whitespace()
            .filter(|word| *word != "|")
            .map(str::to_string)
            .collect();
        if targets.is_empty() {
            return Err("a rule with no target".into());
        }
        let mut ordinary = Vec::new();
        for target in &targets {
            if target.contains('%') {
                return Err("a pattern rule".into());
            }
            if target.starts_with('.') && !target.contains('/') {
                if target == ".PHONY" {
                    for prereq in &prereqs {
                        name_read(prereq)?;
                    }
                    file.phony.extend(prereqs.iter().cloned());
                } else if target == ".SUFFIXES" && prereqs.is_empty()
                    || INERT_SPECIAL.contains(&target.as_str())
                {
                } else {
                    return Err("a special target or suffix rule".into());
                }
                continue;
            }
            name_read(target)?;
            ordinary.push(target.clone());
        }
        if ordinary.is_empty() {
            return match inline {
                Some(recipe) if !recipe.trim().is_empty() => {
                    Err("a recipe on a special target".into())
                }
                // Recipe lines after a special target belong to no rule.
                _ => Ok(Some((Vec::new(), index))),
            };
        }
        if ordinary.len() != targets.len() {
            return Err("a rule mixing special and ordinary targets".into());
        }
        for prereq in &prereqs {
            if prereq.contains('%') {
                return Err("a pattern prerequisite".into());
            }
            if prereq == ".WAIT" {
                return Err("a `.WAIT` prerequisite".into());
            }
            name_read(prereq)?;
        }
        if file.default_goal.is_none() {
            file.default_goal = ordinary.first().cloned();
        }
        for target in &ordinary {
            file.rules
                .entry(target.clone())
                .or_default()
                .prereqs
                .extend(prereqs.iter().cloned());
        }
        if let Some(recipe) = inline {
            add_recipe(file, &ordinary, index, recipe)?;
        }
        Ok(Some((ordinary, index)))
    }

    fn add_recipe(
        file: &mut Makefile,
        targets: &[String],
        rule_line: usize,
        recipe: &str,
    ) -> Result<(), String> {
        if targets.is_empty() {
            return Err("a recipe on a special target".into());
        }
        for target in targets {
            let rule = file.rules.entry(target.clone()).or_default();
            match rule.recipe_line {
                Some(line) if line != rule_line => {
                    return Err("two rules give one target a recipe".into());
                }
                _ => rule.recipe_line = Some(rule_line),
            }
            rule.recipe.push(recipe.to_string());
        }
        Ok(())
    }

    /// A target or prerequisite this reader reads: a relative name in the
    /// project folder.
    fn name_read(name: &str) -> Result<(), String> {
        let plain = !name.is_empty()
            && name.len() <= 255
            && name
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '+' | '/' | '-'))
            && !name.starts_with('/')
            && !name.starts_with('-')
            && !name.split('/').any(|part| part == "..");
        if plain {
            Ok(())
        } else {
            Err("a target name this reader does not read".into())
        }
    }

    /// The automatic variables of one rule's recipe.
    struct Auto<'a> {
        target: &'a str,
        prereqs: &'a [String],
    }

    /// Expands make references from the file's literal definitions; any
    /// other reference refuses.
    fn expand(
        text: &str,
        file: &Makefile,
        auto: Option<&Auto>,
        depth: usize,
    ) -> Result<String, String> {
        if depth > 16 {
            return Err("make variables nest too deep".into());
        }
        let mut out = String::new();
        let mut chars = text.char_indices().peekable();
        while let Some((at, ch)) = chars.next() {
            if ch != '$' {
                out.push(ch);
                continue;
            }
            let Some((_, next)) = chars.next() else {
                return Err("a `$` at the end of a makefile line".into());
            };
            match next {
                '$' => out.push('$'),
                '(' | '{' => {
                    let close = if next == '(' { ')' } else { '}' };
                    let start = at + 2;
                    let end = text[start..]
                        .find(close)
                        .map(|offset| start + offset)
                        .ok_or("an unclosed make reference")?;
                    let inner = &text[start..end];
                    while chars.peek().is_some_and(|(index, _)| *index <= end) {
                        chars.next();
                    }
                    if !var_name(inner) {
                        return Err(if inner.contains([' ', ',', '\t']) {
                            "a make function".into()
                        } else if inner.contains(':') {
                            "a make substitution reference".into()
                        } else {
                            "a make reference this reader does not read".into()
                        });
                    }
                    match file.vars.get(inner) {
                        Some(Var::Recursive(value)) => {
                            out.push_str(&expand(value, file, auto, depth + 1)?)
                        }
                        Some(Var::Simple(value)) => out.push_str(value),
                        None => return Err(format!("`$({inner})` is not defined in the makefile")),
                    }
                }
                '@' | '<' | '^' | '+' | '?' if auto.is_some() => {
                    let auto = auto.expect("checked");
                    match next {
                        '@' => out.push_str(auto.target),
                        '<' => out
                            .push_str(auto.prereqs.first().map(String::as_str).unwrap_or_default()),
                        _ => out.push_str(&auto.prereqs.join(" ")),
                    }
                }
                _ => return Err("a make reference this reader does not read".into()),
            }
            if out.len() > 64 * 1024 {
                return Err("a makefile line expands too far".into());
            }
        }
        Ok(out)
    }

    // --- make: what runs ---------------------------------------------------

    fn walk(
        file: &Makefile,
        goals: &[String],
        folder: &Path,
        engine: Engine<'_>,
    ) -> Result<(), String> {
        let mut seen: HashSet<&str> = HashSet::new();
        let mut stack: Vec<&str> = goals.iter().rev().map(String::as_str).collect();
        while let Some(target) = stack.pop() {
            if !seen.insert(target) {
                continue;
            }
            if seen.len() > 4096 {
                return Err("the makefile reaches too many targets".into());
            }
            match file.rules.get(target) {
                Some(rule) if !rule.recipe.is_empty() => {
                    let auto = Auto {
                        target,
                        prereqs: &rule.prereqs,
                    };
                    for line in &rule.recipe {
                        let command = expand(line, file, Some(&auto), 0)?;
                        recipe_line(&command, folder, engine)
                            .map_err(|why| format!("target `{target}`: {why}"))?;
                    }
                    stack.extend(rule.prereqs.iter().rev().map(String::as_str));
                }
                Some(rule) if file.phony.contains(target) => {
                    stack.extend(rule.prereqs.iter().rev().map(String::as_str));
                }
                None if file.phony.contains(target) => {}
                _ => {
                    return Err(format!(
                        "target `{target}` has no recipe of its own: make looks for an implicit rule"
                    ));
                }
            }
        }
        Ok(())
    }

    /// Programs a recipe line may run, by their lower-case basename.
    const INERT_PROGRAMS: &[&str] = &[
        "echo", "printf", "true", "false", ":", "test", "[", "mkdir", "rmdir", "touch", "cp", "mv",
        "ln", "rm", "cat", "chmod", "cc", "gcc", "clang", "c++", "g++", "clang++", "cpp", "ar",
        "ranlib", "as", "strip",
    ];
    const COMPILERS: &[&str] = &["cc", "gcc", "clang", "c++", "g++", "clang++", "cpp"];

    /// A make recipe line: make's `@`, `-` and `+` prefixes off, then the
    /// rest as [`shell_line`] reads it.
    fn recipe_line(line: &str, folder: &Path, engine: Engine<'_>) -> Result<(), String> {
        let mut command = line.trim_start();
        while let Some(rest) = command.strip_prefix(['@', '-', '+']) {
            command = rest.trim_start();
        }
        shell_line(command, folder, engine)
            .map(drop)
            .map_err(|why| format!("a recipe line {why}"))
    }

    /// A line `sh` runs in `folder`, proven inert: Ok with each program word
    /// as written, or why not, said of the line ("runs `curl`"). Nothing is
    /// stripped: a script's `@echo` is a program `sh` looks up (probed).
    fn shell_line(line: &str, folder: &Path, engine: Engine<'_>) -> Result<Vec<String>, String> {
        let command = line.trim();
        if command.is_empty() {
            return Ok(Vec::new());
        }
        if command.contains(['$', '`', '\n'])
            || command.contains("<(")
            || command.contains(">(")
            || command.contains("<<")
        {
            return Err("expands shell text".into());
        }
        let facts = analyze(Dialect::PosixShell, command);
        if facts.completeness != Completeness::Complete {
            return Err("is not read in full".into());
        }
        if !facts.derived.unplaced_runs.is_empty()
            || !facts.interpreter_sources.is_empty()
            || !facts.stdin_scripts.is_empty()
        {
            return Err("runs a script".into());
        }
        let mut programs = Vec::new();
        for execution in &facts.executions {
            let program = execution.program.normalized.as_str();
            if !execution.program.literal
                || !execution.via.is_empty()
                || execution.program.raw.contains('/')
            {
                return Err("runs a program by path or through a wrapper".into());
            }
            if !INERT_PROGRAMS.contains(&program) {
                return Err(format!("runs `{}`", shown(program)));
            }
            if !options_inert(program, &execution.argv) {
                return Err(format!(
                    "gives `{program}` an option this reader does not read"
                ));
            }
            programs.push(execution.program.raw.clone());
        }
        if !facts.derived.script_files_executed.is_empty() {
            return Err("runs a script".into());
        }
        words_inert(command, folder)?;
        if engine(command, folder) != HeuristicVerdict::Allow {
            return Err("is not an Allow as its own command".into());
        }
        Ok(programs)
    }

    /// A program name for a reason: plain, short, or not shown.
    fn shown(program: &str) -> &str {
        if !program.is_empty()
            && program.len() <= 32
            && program.chars().all(|ch| {
                ch.is_ascii_lowercase()
                    || ch.is_ascii_digit()
                    || matches!(ch, '.' | '_' | '+' | '-')
            })
        {
            program
        } else {
            "a program"
        }
    }

    /// Closed option lists: compilers load plugins, wrappers and specs
    /// files, and the binutils load plugins. A word starting with `@` is a
    /// response file of options the line does not show, for compilers and
    /// binutils alike (Reviewer 14fedb0c, #27415): never inert, for any program.
    fn options_inert(program: &str, argv: &[String]) -> bool {
        if argv.iter().any(|arg| arg.starts_with('@')) {
            return false;
        }
        if COMPILERS.contains(&program) {
            return compiler_options(argv);
        }
        match program {
            "ar" => argv.iter().enumerate().all(|(index, arg)| {
                if index == 0 {
                    let letters = arg.strip_prefix('-').unwrap_or(arg);
                    !letters.is_empty() && letters.chars().all(|ch| ch.is_ascii_alphabetic())
                } else {
                    !arg.starts_with('-')
                }
            }),
            "ranlib" | "strip" => argv.iter().all(|arg| !arg.starts_with('-')),
            "as" => {
                let mut args = argv.iter();
                while let Some(arg) = args.next() {
                    if arg == "-o" {
                        args.next();
                    } else if arg.starts_with('-') {
                        return false;
                    }
                }
                true
            }
            _ => true,
        }
    }

    fn compiler_options(argv: &[String]) -> bool {
        let mut at = 0;
        while at < argv.len() {
            let arg = argv[at].as_str();
            at += 1;
            if arg.starts_with('@') {
                return false;
            }
            if !arg.starts_with('-') || arg == "-" {
                continue;
            }
            if arg.contains(',') {
                return false;
            }
            let rest = |prefix: &str| arg.strip_prefix(prefix);
            let alnum = |text: &str| text.chars().all(|ch| ch.is_ascii_alphanumeric());
            let ok = match arg {
                "-o" | "-MF" | "-MT" | "-MQ" | "-x" => {
                    at += 1;
                    true
                }
                "-I" | "-L" => {
                    // GCC/Clang treat a leading `=` (or `$SYSROOT`) in `-I` / `-L`
                    // as sysroot-prefixed, escaping the project folder.
                    let Some(dir) = argv.get(at) else {
                        return false;
                    };
                    at += 1;
                    !dir.is_empty() && !dir.starts_with(['/', '='])
                }
                "-c" | "-S" | "-E" | "-w" | "-v" | "-pedantic" | "-pedantic-errors"
                | "-pthread" | "-shared" | "-static" | "-M" | "-MM" | "-MD" | "-MMD" | "-MP"
                | "-fPIC" | "-fpic" | "-fPIE" | "-fpie" | "-ansi" | "-pipe" => true,
                "-mllvm" => false,
                _ => {
                    rest("-O").is_some_and(alnum)
                        || rest("-g").is_some_and(alnum)
                        // `-Wl,`, `-Wa,` and `-Wp,` pass options on: a comma
                        // is refused above.
                        || rest("-W").is_some_and(|flag| !flag.is_empty())
                        || rest("-std=").is_some()
                        || rest("-I").is_some_and(|dir| !dir.starts_with(['/', '=']))
                        || rest("-L").is_some_and(|dir| !dir.starts_with(['/', '=']))
                        || rest("-l").is_some()
                        || rest("-D").is_some()
                        || rest("-U").is_some()
                        || rest("-fno-").is_some()
                        || rest("-m").is_some_and(|flag| !flag.is_empty())
                }
            };
            if !ok {
                return false;
            }
        }
        true
    }

    /// Every word stays in the project folder: no absolute path but
    /// `/dev/null`, no `~`, no `..` anywhere in a word (an option's value,
    /// attached or not, included), no brace list the shell would expand, no
    /// option holding a path (compilers' read-only `-I`/`-L` aside), no
    /// dot-file glob, no shell assignment, no credential file, and nothing
    /// through a symbolic link (Reviewer 14fedb0c, review #27419), an option's
    /// attached value included (Reviewer 8d92ddda item 7).
    fn words_inert(command: &str, folder: &Path) -> Result<(), String> {
        let outside = || Err("names a path outside the project folder".to_string());
        let mut prev_search_flag = false;
        for word in command.split(|ch: char| ch.is_whitespace() || ";&|<>()".contains(ch)) {
            let word: String = word
                .chars()
                .filter(|ch| !matches!(ch, '\'' | '"' | '\\'))
                .collect();
            if word.is_empty() {
                continue;
            }
            let after_search_flag = std::mem::replace(&mut prev_search_flag, false);
            if word.contains(['{', '}']) {
                return Err("has a brace list the shell expands".into());
            }
            if word.contains('~') || word.contains("..") {
                return outside();
            }
            if word.starts_with('/') && word != "/dev/null" {
                return outside();
            }
            if after_search_flag && word.starts_with('=') {
                return outside();
            }
            if word.starts_with('-') {
                if word == "-I" || word == "-L" {
                    prev_search_flag = true;
                    continue;
                }
                let search = word
                    .strip_prefix("-I")
                    .or_else(|| word.strip_prefix("-L"))
                    .filter(|val| !val.is_empty());
                if search.is_some_and(|val| val.starts_with(['/', '='])) {
                    return outside();
                }
                if search.is_none() && word.contains('/') {
                    return Err("gives a path in an option".into());
                }
                // Reviewer 8d92ddda item 7 (review #28141): a value may be
                // attached, after `=` of a long option (`--target-directory=
                // link`) or anywhere after a short one's letters (`-tlink`,
                // `-pRtlink`), and gets the checks a word of its own gets.
                let values: Vec<&str> = if word.starts_with("--") {
                    word.split_once('=')
                        .map(|(_, value)| value)
                        .into_iter()
                        .collect()
                } else {
                    (1..word.len())
                        .filter(|at| word.is_char_boundary(*at))
                        .map(|at| &word[at..])
                        .collect()
                };
                // A place after a `/` is inside a path, not a value's start.
                for value in values
                    .into_iter()
                    .filter(|value| !value.is_empty() && !value.starts_with('/'))
                {
                    value_inert(value, folder)?;
                }
                continue;
            }
            if word.starts_with('.') && word.contains(['*', '?', '[']) {
                return Err("globs dot files".into());
            }
            if word.split_once('=').is_some_and(|(name, _)| {
                name.chars()
                    .next()
                    .is_some_and(|ch| ch.is_ascii_alphabetic() || ch == '_')
                    && name
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            }) {
                return Err("sets a shell variable".into());
            }
            let base = word.rsplit('/').next().unwrap_or(&word);
            if mw_core::credential_paths::is_credential_read_path(&word)
                || mw_core::credential_paths::sensitive_name(base).is_some()
            {
                return Err("names a credential file".into());
            }
            if through_link(folder, &word) {
                return Err("names a path through a symbolic link".into());
            }
        }
        Ok(())
    }

    /// An option's attached value: no dot-file glob, no credential file,
    /// nothing through a symbolic link (where it may lead outside is the
    /// whole word's check).
    fn value_inert(value: &str, folder: &Path) -> Result<(), String> {
        if value.starts_with('.') && value.contains(['*', '?', '[']) {
            return Err("globs dot files".into());
        }
        let base = value.rsplit('/').next().unwrap_or(value);
        if mw_core::credential_paths::is_credential_read_path(value)
            || mw_core::credential_paths::sensitive_name(base).is_some()
        {
            return Err("names a credential file".into());
        }
        if through_link(folder, value) {
            return Err("names a path through a symbolic link".into());
        }
        Ok(())
    }

    fn through_link(folder: &Path, word: &str) -> bool {
        let mut path = folder.to_path_buf();
        for part in Path::new(word).components() {
            path.push(part);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if meta.file_type().is_symlink() => return true,
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        false
    }

    /// Each rule as (target, prerequisites, raw recipe lines), sorted.
    #[cfg(test)]
    pub(super) type ParsedRules = Vec<(String, Vec<String>, Vec<String>)>;

    #[cfg(test)]
    pub(super) fn parse_for_tests(text: &str) -> Result<ParsedRules, String> {
        let file = parse(text)?;
        let mut rules: Vec<_> = file
            .rules
            .iter()
            .map(|(target, rule)| (target.clone(), rule.prereqs.clone(), rule.recipe.clone()))
            .collect();
        rules.sort();
        Ok(rules)
    }
}

#[cfg(all(test, unix))]
#[path = "configured_inert_tests.rs"]
mod tests;

#[cfg(all(test, not(unix)))]
mod non_unix_tests {
    use mw_core::command_facts::{Dialect, analyze};
    use mw_core::types::HeuristicVerdict;

    use super::{REASON, review};

    #[test]
    fn review_on_non_unix_always_flags_configured_tools_even_with_inert_files_present() {
        let tmp = tempfile::tempdir().expect("tempdir");
        std::fs::write(
            tmp.path().join("package.json"),
            r#"{"name":"demo","scripts":{"test":"echo ok"}}"#,
        )
        .expect("write package.json");
        std::fs::write(tmp.path().join("Makefile"), "all:\n\techo ok\n").expect("write Makefile");
        let root = tmp.path().canonicalize().expect("canonicalize tempdir");

        let engine = |_cmd: &str, _dir: &std::path::Path| HeuristicVerdict::Allow;
        for cmd in [
            "npm test",
            "pnpm test",
            "yarn test",
            "bun run test",
            "make all",
        ] {
            let facts = analyze(Dialect::PosixShell, cmd);
            let why = review(cmd, &facts, Ok(&root), &engine);
            assert!(
                why.as_deref().is_some_and(|msg| {
                    msg.starts_with(REASON)
                        && msg.contains("its files are not read on this platform")
                }),
                "non-unix review({cmd:?}) must fail closed before reading files, got {why:?}"
            );
        }
    }
}
