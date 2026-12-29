//! Derived facts (shared-command-parser T7.1): the scripts a command
//! executes, the files it reads, its redirect targets and its network
//! programs. The walker reports what it sees through [`Collector`]; this
//! module holds the tables and the rules. Descriptions only, never verdicts,
//! and nothing is read from disk.
//!
//! - Scripts are `cd`-aware: a literal `cd DIR` earlier in the same
//!   sequential list prefixes later relative scripts. The walker never lets
//!   a `cd` leak out of a subshell, a compound, a pipeline stage or a
//!   re-parsed text.
//! - Files read are the literal file operands of the reader programs, plus
//!   literal `<` targets. Like the legacy judge-context extraction, they are
//!   not `cd`-adjusted.

use crate::command_ast::RedirectionKind;

use super::model::{DerivedFacts, RedirectTarget};

/// Programs whose operands are files they read: the judge context
/// `READERS` (`proxy/src/judge_context.rs`, `files_read_by_command`) and
/// the readers of the strict analysis `FILE_READERS`
/// (`command_ast/analysis.rs`). `tee` (it writes its operands), `tr`
/// (character sets) and `read` (variable names) are left out, and the
/// copiers count only their sources (Wave F, F2 M1).
const FILE_READERS: &[&str] = &[
    // judge_context READERS
    "cat", "head", "tail", "less", "more", "bat", "nl", "source", ".", "wc",
    // command_ast FILE_READERS that read their operands (`tar` and `zip` are
    // left out: an operand may be the archive they write; Wave F, F2
    // re-check). `openssl` reads `-in`/operand files, `xxd` and `strings`
    // read their operand (J3-5).
    "grep", "egrep", "fgrep", "rg", "sed", "awk", "gawk", "mawk", "nawk", "base64", "gzip", "sort",
    "cut", "xxd", "strings",
    "openssl", // EA-3: additional readers handled carefully in `reader_operands`.
    "jq", "rsync", "patch", "psql", "sqlite3", "mysql", "make", "git", "tar", "split", "csplit",
    // Copiers: their sources (see `reader_operands`).
    "cp", "mv", "install", "ln", "dd",
];

/// Readers whose last operand is the destination, unless a target directory
/// was given by option.
const COPIERS: &[&str] = &["cp", "mv", "install", "ln"];

/// Options that name a copier's target directory.
const TARGET_OPTIONS: &[&str] = &["-t", "--target-directory"];

/// Readers whose first operand is a pattern or program text, unless a
/// pattern or script was given by option.
const PATTERN_FIRST: &[&str] = &[
    "grep", "egrep", "fgrep", "rg", "sed", "awk", "gawk", "mawk", "nawk",
];

/// Options whose next word is a value, not a file, per reader (legacy
/// `files_read_by_command` for the rest), and the options among them that
/// supply the pattern or script of a [`PATTERN_FIRST`] reader.
fn value_options(program: &str) -> (&'static [&'static str], &'static [&'static str]) {
    match program {
        "grep" | "egrep" | "fgrep" | "rg" => (
            &[
                "-e",
                "-f",
                "-m",
                "-A",
                "-B",
                "-C",
                "--regexp",
                "--file",
                "--max-count",
            ],
            &["-e", "-f", "--regexp", "--file"],
        ),
        "sed" => (
            &["-e", "-f", "--expression", "--file"],
            &["-e", "-f", "--expression", "--file"],
        ),
        "awk" | "gawk" | "mawk" | "nawk" => (
            &[
                "-f",
                "--file",
                "-e",
                "--source",
                "-v",
                "--assign",
                "-F",
                "--field-separator",
                "-i",
                "--include",
                "-E",
                "--exec",
            ],
            &["-f", "--file", "-e", "--source", "-E", "--exec"],
        ),
        "cp" | "mv" | "ln" => (&["-t", "--target-directory", "-S", "--suffix"], &[]),
        "install" => (
            &[
                "-t",
                "--target-directory",
                "-S",
                "--suffix",
                "-m",
                "-o",
                "-g",
                "--mode",
                "--owner",
                "--group",
            ],
            &[],
        ),
        // `-o FILE` is the output (Wave F, F2 re-check).
        "sort" => (
            &[
                "-o",
                "--output",
                "-k",
                "--key",
                "-t",
                "--field-separator",
                "-S",
                "-T",
            ],
            &[],
        ),
        "base64" => (&["-o", "--output", "-w", "--wrap"], &[]),
        // `gzip -c` means `--stdout` (boolean flag), not a byte count like `head -c`.
        "gzip" => (&["-S", "--suffix"], &[]),
        _ => (&["-n", "-c", "--lines", "--bytes"], &[]),
    }
}

/// Script file extensions (`judge_context::hydrate_invoked_scripts`).
const SCRIPT_EXTENSIONS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".php", ".lua", ".ps1", ".js", ".mjs", ".cjs",
    ".ts", ".mts", ".cts",
];

/// Extended script file extensions including Node/TS/PHP scripts, used for
/// detecting unplaced script operands after a non-literal option word.
const ANY_SCRIPT_EXTENSIONS: &[&str] = &[
    ".sh", ".bash", ".zsh", ".py", ".rb", ".pl", ".php", ".lua", ".ps1", ".js", ".mjs", ".cjs",
    ".ts", ".mts", ".cts",
];

/// Interpreters that run a script file named by their first operand
/// (`judge_context::hydrate_invoked_scripts` runners that are not shells;
/// shells and `source` are resolved by the wrapper registry).
const INTERPRETERS: &[&str] = &[
    "python",
    "python3",
    "perl",
    "ruby",
    "php",
    "node",
    "lua",
    "pwsh",
    "powershell",
    "bun",
    "deno",
    "tsx",
    "ts-node",
];

/// Versioned or suffixed Python interpreters (`python`, `python3`,
/// `python3.12`, `python3.14t`, `pythonw`, `pypy3`, `pypy3.10`), already
/// normalized (lower-case basename, `.exe` stripped). Excludes non-interpreters
/// like `python3-config` and scripts like `python_helper.sh`.
pub fn is_python_interpreter(program: &str) -> bool {
    let Some(rest) = program
        .strip_prefix("python")
        .or_else(|| program.strip_prefix("pypy"))
    else {
        return false;
    };
    if matches!(rest, "" | "w") {
        return true;
    }
    let rest = rest.trim_end_matches(['t', 'w']);
    !rest.is_empty()
        && rest.as_bytes()[0].is_ascii_digit()
        && rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && !rest.ends_with('.')
        && !rest.contains("..")
}

fn is_interpreter(program: &str) -> bool {
    INTERPRETERS.contains(&program) || is_python_interpreter(program)
}

/// Options that make an interpreter run inline text, not a file.
const INLINE_OPTIONS: &[&str] = &["-c", "-e", "-m", "--eval", "-Command", "-EncodedCommand"];

/// Network programs: `PatternType::NetworkDetect` in `heuristic.rs` and the
/// chains `NETWORK` list in `tool_chains.rs` (a subset).
const NETWORK_PROGRAMS: &[&str] = &[
    "curl", "wget", "nc", "ncat", "aria2c", "fetch", "httpie", "socat", "tftp", "telnet", "ftp",
    "ssh",
];

/// A word usable as a path: non-empty, not an option, and with no
/// expansion, glob or shell punctuation (legacy `files_read_by_command`).
pub(crate) fn literal_path(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && !word.contains([
            '$', '`', '*', '?', '(', ')', '{', '}', '<', '>', '|', '&', ';', '~', '[',
        ])
}

/// Whether every `[` in `word` closes with `]` within the same path component
/// and is non-empty (balanced shell character class, e.g. `mw-decoy.[e]nv`).
fn has_balanced_class_brackets(word: &str) -> bool {
    let bytes = word.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut j = i + 1;
            if j < bytes.len() && matches!(bytes[j], b'!' | b'^') {
                j += 1;
            }
            let first = j;
            let mut closed = false;
            while j < bytes.len() {
                if bytes[j] == b'/' {
                    return false;
                }
                if bytes[j] == b']' && j > first {
                    closed = true;
                    break;
                }
                j += 1;
            }
            if !closed {
                return false;
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    true
}

/// Read-only companion to [`literal_path`] that also admits balanced `[...]`
/// character-class globs (e.g. `.[e]nv`, `mw-decoy.[e]nv`) so read extractors
/// never silently drop class-globbed credential paths (`V1-H1`, `V1-H2`).
pub(crate) fn literal_or_class_glob_path(word: &str) -> bool {
    !word.is_empty()
        && !word.starts_with('-')
        && !word.contains([
            '$', '`', '*', '?', '(', ')', '{', '}', '<', '>', '|', '&', ';', '~',
        ])
        && has_balanced_class_brackets(word)
}

/// R53 (review, Windows x64 W3 v50, 2026-10-19): a redirect target the parser
/// already reads as literal keeps its text as a path, so an 8.3 profile path
/// (`C:\Users\MWQUAL~1\…`) and `C:\Program Files (x86)\…` are recorded. In
/// a literal word, `~ ( ) { } & ;` are plain text: an unquoted leading `~`
/// or a brace list makes the word non-literal, and unquoted operators end
/// it. Only `=~` and `:~` in the raw word still disqualify it (bash expands
/// a tilde there in assignment-like words). Expansion and glob characters
/// stay excluded, as in [`literal_path`].
pub(crate) fn literal_target_path(raw: &str, value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.contains(['$', '`', '*', '?', '<', '>', '|', '['])
        && !raw.contains("=~")
        && !raw.contains(":~")
}

/// Input-redirect companion to [`literal_target_path`] that also permits
/// balanced `[...]` character-class globs (e.g. `< $HOME/.config/mw-decoy.[e]nv`,
/// `V1-H3` / `V15`) while leaving write-redirect `unlisted_write_targets`
/// semantics untouched.
pub(crate) fn input_redirect_target_path(raw: &str, value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('-')
        && !value.contains(['$', '`', '*', '?', '<', '>', '|'])
        && !raw.contains("=~")
        && !raw.contains(":~")
        && has_balanced_class_brackets(value)
}

/// judge-glob-redirect-state (review #24645): whether a write redirect target
/// that [`literal_target_path`] refuses still has known text, and how to read
/// it. `Some(None)`: a name only, the value as written (a literal word, or an
/// unquoted one whose glob characters are all quoted). `Some(Some(pattern))`:
/// an unquoted glob with nothing else that expands, read as [`glob_pattern`]
/// and as its own name. `None` otherwise: an expansion, a substitution, a
/// tilde or brace expansion, an option-like or empty word, or a tilde in an
/// assignment-like word, all of which stay with the judge as before.
pub(crate) fn unlisted_target_reading(
    raw: &str,
    value: &str,
    literal: bool,
    plain: bool,
) -> Option<Option<String>> {
    if value.is_empty() || value.starts_with('-') || raw.contains("=~") || raw.contains(":~") {
        return None;
    }
    if literal {
        return Some(None);
    }
    if !plain {
        return None;
    }
    match glob_pattern(raw, value) {
        GlobWord::Dynamic => None,
        GlobWord::Read {
            pattern,
            active: true,
        } => Some(Some(pattern)),
        GlobWord::Read { active: false, .. } => Some(None),
        // A word this lexer does not read back to its value keeps r2's
        // reading: the whole value as the pattern, when nothing in it expands.
        GlobWord::Unread => (!raw.contains(['$', '`', '{', '}'])
            && !value.contains(['$', '`', '<', '>', '|', '{', '}'])
            && value.contains(['*', '?', '[']))
        .then(|| Some(value.to_string())),
    }
}

/// How [`glob_pattern`] reads an unquoted word with no substitution.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum GlobWord {
    /// Something in it expands: an unquoted or double-quoted `$` or backtick,
    /// an unquoted brace, or a leading unquoted `~`.
    Dynamic,
    /// The word does not read back to its value here.
    Unread,
    /// The pattern bash matches, and whether any glob character is active.
    Read { pattern: String, active: bool },
}

/// review #24796 item 1, #24815 item 2, #24832 item 1: the pattern an
/// unquoted word makes (`raw` as written, `value` with quotes removed). An
/// unquoted `*`, `?` or `[` stays active; a single- or double-quoted or
/// backslash-escaped one is written as a one-character class (`[*]`, `[?]`,
/// `[[]`), and a quoted `$` is an ordinary character. An active class (`[`
/// to the first active `]` that is not its first member, as bash reads it)
/// holding a quoted member (a quoted `!` is a member, not a negation) has no
/// exact spelling in the matcher, so it becomes `?`: one character, as the
/// class is (the matcher reads a `?` as one byte or one whole multibyte
/// character, review #24843), so the rest of the name still counts as
/// evidence. A `[` with no
/// closing `]` in its path component is literal, as in bash.
pub(crate) fn glob_pattern(raw: &str, value: &str) -> GlobWord {
    #[derive(PartialEq)]
    enum Quote {
        Outside,
        Single,
        Double,
    }
    if raw.starts_with('~') {
        return GlobWord::Dynamic;
    }
    let mut quote = Quote::Outside;
    let mut dequoted = String::new();
    let (mut components, mut current) = (Vec::new(), String::new());
    let mut active_glob = false;
    // The open class's characters as (character, active), after its `[`.
    let mut class: Option<Vec<(char, bool)>> = None;
    // One character outside a class, written as the matcher reads it.
    fn outside(current: &mut String, active_glob: &mut bool, ch: char, active: bool) {
        match (ch, active) {
            ('*' | '?', true) => {
                *active_glob = true;
                current.push(ch);
            }
            ('*', false) => current.push_str("[*]"),
            ('?', false) => current.push_str("[?]"),
            ('[', _) => current.push_str("[[]"),
            _ => current.push(ch),
        }
    }
    // A `[` whose class never closed is literal, and so is what followed it
    // (no active `]` came, so no later `[` closes either).
    fn unclosed(current: &mut String, active_glob: &mut bool, members: Vec<(char, bool)>) {
        current.push_str("[[]");
        for (ch, active) in members {
            outside(current, active_glob, ch, active);
        }
    }
    let mut chars = raw.chars().peekable();
    while let Some(ch) = chars.next() {
        let (ch, active) = match (&quote, ch) {
            (Quote::Outside, '\'') => {
                quote = Quote::Single;
                continue;
            }
            (Quote::Outside, '"') => {
                quote = Quote::Double;
                continue;
            }
            (Quote::Outside, '\\') => match chars.next() {
                Some(next) => (next, false),
                None => return GlobWord::Unread,
            },
            (Quote::Outside | Quote::Double, '$' | '`') | (Quote::Outside, '{' | '}') => {
                return GlobWord::Dynamic;
            }
            (Quote::Outside, ch) => (ch, true),
            (Quote::Single, '\'') | (Quote::Double, '"') => {
                quote = Quote::Outside;
                continue;
            }
            (Quote::Double, '\\') => match chars.peek() {
                Some(&next @ ('"' | '\\' | '$' | '`')) => {
                    chars.next();
                    (next, false)
                }
                _ => ('\\', false),
            },
            (_, ch) => (ch, false),
        };
        dequoted.push(ch);
        if ch == '/' {
            if let Some(members) = class.take() {
                unclosed(&mut current, &mut active_glob, members);
            }
            components.push(std::mem::take(&mut current));
            continue;
        }
        if let Some(members) = class.as_mut() {
            let negation = usize::from(matches!(members.first(), Some(('!' | '^', true))));
            if ch == ']' && active && members.len() > negation {
                let members = class.take().unwrap_or_default();
                active_glob = true;
                if members.iter().any(|(_, active)| !active) {
                    current.push('?');
                } else {
                    current.push('[');
                    current.extend(members.iter().map(|(ch, _)| ch));
                    current.push(']');
                }
            } else {
                members.push((ch, active));
            }
            continue;
        }
        if ch == '[' && active {
            class = Some(Vec::new());
            continue;
        }
        outside(&mut current, &mut active_glob, ch, active);
    }
    if quote != Quote::Outside || dequoted != value {
        return GlobWord::Unread;
    }
    if let Some(members) = class.take() {
        unclosed(&mut current, &mut active_glob, members);
    }
    components.push(current);
    GlobWord::Read {
        pattern: components.join("/"),
        active: active_glob,
    }
}

pub(crate) fn has_script_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !lower.starts_with("http://")
        && !lower.starts_with("https://")
        && SCRIPT_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
}

pub(crate) fn has_any_script_extension(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    !lower.starts_with("http://")
        && !lower.starts_with("https://")
        && ANY_SCRIPT_EXTENSIONS
            .iter()
            .any(|ext| lower.len() > ext.len() && lower.ends_with(ext))
}

/// `path` as seen from the literal directory `cwd` (absolute paths stay).
pub(crate) fn in_directory(cwd: Option<&str>, path: &str) -> String {
    match cwd {
        Some(dir) if !path.starts_with('/') => {
            let mut relative = path;
            while let Some(rest) = relative.strip_prefix("./") {
                relative = rest;
            }
            format!("{}/{relative}", dir.trim_end_matches('/'))
        }
        _ => path.to_string(),
    }
}

/// The directory a `cd` with these (all literal) operands moves to, joined
/// to the current one. `None` when it cannot be known (`cd`, `cd -`, an
/// option or a non-path operand). Accepts POSIX `--` before the directory.
pub(crate) fn cd_target(cwd: Option<&str>, args: &[&str]) -> Option<String> {
    match args {
        [dir] | ["--", dir] if literal_path(dir) => Some(in_directory(cwd, dir)),
        _ => None,
    }
}

/// Whether `program` is one of the readers whose literal operands are facts.
pub(crate) fn is_file_reader(program: &str) -> bool {
    let canonical = super::wrappers::canonical_program_name(program);
    FILE_READERS.contains(&canonical.as_str())
}

/// The file operands a reader program reads. Empty for other programs.
pub(crate) fn reader_operands<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    let canonical = super::wrappers::canonical_program_name(program);
    let program = canonical.as_str();
    if !FILE_READERS.contains(&program) {
        return Vec::new();
    }
    if program == "openssl" {
        // `-in`/`-inkey` name the input, and a subcommand such as `dgst`
        // may take one operand file. Output and parameter options are not
        // reads; the first non-option after the subcommand is the operand.
        let mut files = Vec::new();
        for (index, arg) in args.iter().enumerate() {
            if *arg == "-in" || *arg == "-inkey" {
                if let Some(value) = args.get(index + 1)
                    && literal_path(value)
                {
                    files.push(*value);
                }
            } else if let Some(value) = arg
                .strip_prefix("-in=")
                .or_else(|| arg.strip_prefix("-inkey="))
                && literal_path(value)
            {
                files.push(value);
            }
        }
        if files.is_empty() && args.len() > 1 {
            let mut skip_value = false;
            for arg in &args[1..] {
                if skip_value {
                    skip_value = false;
                    continue;
                }
                if matches!(
                    *arg,
                    "-out" | "-keyout" | "-signature" | "-passin" | "-passout" | "-pubout"
                ) {
                    skip_value = true;
                    continue;
                }
                if arg.starts_with('-') {
                    continue;
                }
                if literal_path(arg) {
                    files.push(*arg);
                }
                break;
            }
        }
        return files;
    }
    if program == "dd" {
        // `dd` reads only its `if=` file.
        return args
            .iter()
            .filter_map(|arg| arg.strip_prefix("if="))
            .filter(|path| literal_path(path))
            .collect();
    }
    if matches!(program, "split" | "csplit") {
        // `split [OPTS] [INPUT [PREFIX]]` and `csplit [OPTS] FILE PATTERN...`:
        // only the first non-option positional operand is the read input file.
        let val_opts: &[&str] = if program == "split" {
            &[
                "-a",
                "-b",
                "-C",
                "-l",
                "-n",
                "-t",
                "--suffix-length",
                "--additional-suffix",
                "--bytes",
                "--line-bytes",
                "--lines",
                "--number",
                "--separator",
                "--filter",
            ]
        } else {
            &["-b", "-f", "-n", "--suffix-format", "--prefix", "--digits"]
        };
        let mut skip_next = false;
        let mut after_sep = false;
        for arg in args {
            if skip_next {
                skip_next = false;
                continue;
            }
            if !after_sep && *arg == "--" {
                after_sep = true;
                continue;
            }
            if !after_sep && arg.starts_with('-') && *arg != "-" {
                if val_opts.contains(arg) {
                    skip_next = true;
                }
                continue;
            }
            if *arg != "-" && literal_or_tilde_or_class_glob_path(arg) {
                return vec![*arg];
            }
            break;
        }
        return Vec::new();
    }
    if matches!(
        program,
        "jq" | "rsync" | "patch" | "psql" | "sqlite3" | "mysql" | "make" | "git" | "tar"
    ) {
        return extra_reader_operands(program, args);
    }
    if program == "install"
        && args
            .iter()
            .take_while(|a| **a != "--")
            .any(|a| *a == "-d" || *a == "--directory")
    {
        return Vec::new();
    }
    let (valued, pattern_options) = value_options(program);
    let is_awk_family = matches!(program, "awk" | "gawk" | "mawk" | "nawk");
    let is_pattern_file_reader =
        matches!(program, "grep" | "egrep" | "fgrep" | "rg" | "sed") || is_awk_family;
    let takes_attached_or_next_file = |arg: &str| {
        is_pattern_file_reader
            && (matches!(arg, "-f" | "--file")
                || cluster_takes_file_value(program, arg)
                || attached_file_flag_value(program, arg).is_some())
    };
    let pattern_by_option = args.iter().any(|arg| {
        pattern_options.contains(arg)
            || takes_attached_or_next_file(arg)
            || (matches!(program, "grep" | "egrep" | "fgrep" | "rg")
                && (arg.starts_with("--regexp=") || (arg.starts_with("-e") && arg.len() > 2)))
            || (program == "sed" && arg.starts_with("--expression="))
            || (is_awk_family
                && (arg.starts_with("--source=")
                    || arg.starts_with("--exec=")
                    || (arg.starts_with("-e") && arg.len() > 2)))
    });
    let mut skip_pattern = PATTERN_FIRST.contains(&program) && !pattern_by_option;
    // A copier's short-option cluster containing `t` takes the target
    // directory as the next word when `t` ends the cluster (`-rt DIR`) or
    // attached right after `t` (`-tDIR`, `-rtDIR`).
    let target_cluster = |arg: &str| {
        COPIERS.contains(&program)
            && arg.len() > 2
            && arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.ends_with('t')
            && !arg[1..arg.len() - 1]
                .chars()
                .any(|ch| matches!(ch, 'S' | 'm' | 'o' | 'g'))
    };
    let attached_target_option =
        |arg: &str| COPIERS.contains(&program) && attached_target_dir(program, arg).is_some();
    let mut skip_value = false;
    let mut capture_expr = false;
    let mut capture_file = false;
    let mut capture_awk_assign = false;
    let mut files = Vec::new();
    let mut flag_files = Vec::new();
    let mut awk_assign_paths: Vec<&'a str> = Vec::new();
    let mut program_texts: Vec<&'a str> = Vec::new();
    for arg in args {
        if skip_value {
            if capture_file {
                if literal_or_tilde_or_class_glob_path(arg)
                    || (is_pattern_file_reader && arg.starts_with("<(") && arg.ends_with(')'))
                {
                    flag_files.push(*arg);
                }
                capture_file = false;
            } else if capture_expr {
                program_texts.push(*arg);
                capture_expr = false;
            } else if capture_awk_assign {
                if let Some((_, val)) = arg.split_once('=')
                    && literal_or_tilde_or_class_glob_path(val)
                {
                    awk_assign_paths.push(val);
                }
                capture_awk_assign = false;
            }
            skip_value = false;
            continue;
        }
        if program == "sed"
            && let Some(expr) = arg.strip_prefix("--expression=")
        {
            program_texts.push(expr);
            continue;
        }
        if is_awk_family
            && let Some(assign) = arg
                .strip_prefix("--assign=")
                .or_else(|| arg.strip_prefix("-v").filter(|s| !s.is_empty()))
        {
            if let Some((_, val)) = assign.split_once('=')
                && literal_or_tilde_or_class_glob_path(val)
            {
                awk_assign_paths.push(val);
            }
            continue;
        }
        if is_pattern_file_reader && let Some(path) = attached_file_flag_value(program, arg) {
            if literal_or_tilde_or_class_glob_path(path)
                || (path.starts_with("<(") && path.ends_with(')'))
            {
                flag_files.push(path);
            }
            continue;
        }
        if attached_target_option(arg) {
            continue;
        }
        if valued.contains(arg)
            || target_cluster(arg)
            || (is_pattern_file_reader && cluster_takes_file_value(program, arg))
        {
            capture_file = is_pattern_file_reader
                && (matches!(*arg, "-f" | "--file") || cluster_takes_file_value(program, arg));
            capture_expr = (program == "sed" && matches!(*arg, "-e" | "--expression"))
                || (is_awk_family && matches!(*arg, "-e" | "--source" | "-E" | "--exec"));
            capture_awk_assign = is_awk_family && matches!(*arg, "-v" | "--assign");
            skip_value = true;
            continue;
        }
        if arg.starts_with('-') {
            continue;
        }
        if skip_pattern {
            if is_awk_family || program == "sed" {
                program_texts.push(*arg);
            }
            skip_pattern = false;
            continue;
        }
        files.push(*arg);
    }
    if is_awk_family {
        let mut awk_uses_io = false;
        for script in &program_texts {
            files.extend(awk_getline_files(script));
            let lower = script.to_ascii_lowercase();
            let has_ident = |needle: &str| {
                let bytes = lower.as_bytes();
                let mut pos = 0;
                while let Some(rel) = lower[pos..].find(needle) {
                    let s = pos + rel;
                    let e = s + needle.len();
                    let l_ok =
                        s == 0 || !(bytes[s - 1].is_ascii_alphanumeric() || bytes[s - 1] == b'_');
                    let r_ok =
                        e == bytes.len() || !(bytes[e].is_ascii_alphanumeric() || bytes[e] == b'_');
                    if l_ok && r_ok {
                        return true;
                    }
                    pos = e;
                }
                false
            };
            if has_ident("getline") || has_ident("system") {
                awk_uses_io = true;
            }
        }
        if awk_uses_io {
            files.extend(awk_assign_paths);
        }
    } else if program == "sed" {
        for script in program_texts {
            files.extend(sed_rw_files(script));
        }
    }
    if COPIERS.contains(&program)
        && !args.iter().any(|arg| {
            TARGET_OPTIONS.contains(arg)
                || arg.starts_with("--target-directory=")
                || target_cluster(arg)
                || attached_target_option(arg)
        })
    {
        // The last operand is the destination; one operand copies nothing.
        if files.len() < 2 {
            return Vec::new();
        }
        files.pop();
    }
    files.retain(|arg| literal_or_tilde_or_class_glob_path(arg));
    files.extend(flag_files);
    files
}

fn literal_or_tilde_path(word: &str) -> bool {
    if let Some(rest) = crate::credential_paths::strip_tilde_user_prefix(word) {
        literal_path(rest)
    } else {
        literal_path(word)
    }
}

pub(crate) fn literal_or_tilde_or_class_glob_path(word: &str) -> bool {
    if let Some(rest) = crate::credential_paths::strip_tilde_user_prefix(word) {
        literal_or_class_glob_path(rest)
    } else {
        literal_or_class_glob_path(word)
    }
}

fn attached_target_dir<'a>(program: &str, arg: &'a str) -> Option<&'a str> {
    if let Some(dir) = arg.strip_prefix("--target-directory=") {
        return (!dir.is_empty()).then_some(dir);
    }
    let cluster = arg.strip_prefix('-')?;
    if cluster.is_empty() || cluster.starts_with('-') {
        return None;
    }
    for (at, ch) in cluster.char_indices() {
        if ch == 't' {
            let rest = &cluster[at + 1..];
            return (!rest.is_empty()).then_some(rest);
        }
        if ch == 'S' || (program == "install" && matches!(ch, 'm' | 'o' | 'g')) {
            return None;
        }
    }
    None
}

fn extra_reader_operands<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    let mut files: Vec<&'a str> = Vec::new();
    match program {
        "jq" => {
            let mut has_filter = false;
            let mut skip_next = 0usize;
            let mut capture_next = false;
            let mut after_sep = false;
            let mut pos: Vec<&'a str> = Vec::new();
            for &arg in args {
                if skip_next > 0 {
                    skip_next -= 1;
                    if capture_next && skip_next == 0 {
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                        capture_next = false;
                    }
                    continue;
                }
                if !after_sep && arg == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep && arg.starts_with('-') && arg != "-" {
                    if matches!(arg, "-f" | "--from-file") {
                        has_filter = true;
                        skip_next = 1;
                        capture_next = true;
                        continue;
                    }
                    if let Some(path) = arg.strip_prefix("--from-file=") {
                        has_filter = true;
                        if literal_or_tilde_path(path) {
                            files.push(path);
                        }
                        continue;
                    }
                    if matches!(arg, "--slurpfile" | "--rawfile" | "--argfile") {
                        skip_next = 2;
                        capture_next = true;
                        continue;
                    }
                    if matches!(arg, "--arg" | "--argjson") {
                        skip_next = 2;
                        continue;
                    }
                    if matches!(arg, "-L" | "--indent") {
                        skip_next = 1;
                        continue;
                    }
                    continue;
                }
                pos.push(arg);
            }
            let skip = usize::from(!has_filter);
            for p in pos.into_iter().skip(skip) {
                if literal_path(p) {
                    files.push(p);
                }
            }
        }
        "rsync" => {
            const VALUED: &[&str] = &[
                "-e",
                "--rsh",
                "--exclude",
                "--include",
                "--filter",
                "--chmod",
                "--chown",
                "--backup-dir",
                "--suffix",
                "--compare-dest",
                "--copy-dest",
                "--link-dest",
                "--log-file",
                "--temp-dir",
                "--out-format",
                "--port",
                "--bwlimit",
                "--timeout",
                "--contimeout",
                "--max-size",
                "--min-size",
                "--modify-window",
                "--partial-dir",
            ];
            const FILE_OPTS: &[&str] = &[
                "--files-from",
                "--exclude-from",
                "--include-from",
                "--password-file",
            ];
            let mut skip_next = false;
            let mut capture_next = false;
            let mut after_sep = false;
            let mut pos: Vec<&'a str> = Vec::new();
            for &arg in args {
                if skip_next {
                    skip_next = false;
                    if capture_next {
                        capture_next = false;
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                    }
                    continue;
                }
                if !after_sep && arg == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep && arg.starts_with('-') && arg != "-" {
                    if FILE_OPTS.contains(&arg) {
                        skip_next = true;
                        capture_next = true;
                        continue;
                    }
                    if let Some((flag, val)) = arg.split_once('=')
                        && FILE_OPTS.contains(&flag)
                    {
                        if literal_or_tilde_path(val) {
                            files.push(val);
                        }
                        continue;
                    }
                    if VALUED.contains(&arg) {
                        skip_next = true;
                        continue;
                    }
                    continue;
                }
                pos.push(arg);
            }
            if pos.len() >= 2 {
                pos.pop();
                for p in pos {
                    // Skip remote specs like `user@host:path` or `host::mod`.
                    if !p.contains("::")
                        && !p.split('/').next().is_some_and(|head| head.contains(':'))
                        && literal_path(p)
                    {
                        files.push(p);
                    }
                }
            }
        }
        "patch" => {
            const VALUED: &[&str] = &[
                "-p",
                "--strip",
                "-d",
                "--directory",
                "-o",
                "--output",
                "-r",
                "--reject-file",
                "-B",
                "--prefix",
                "-Y",
                "--basename-prefix",
                "-z",
                "--suffix",
                "-V",
                "--version-control",
                "-D",
                "--ifdef",
                "-F",
                "--fuzz",
                "-g",
                "--get",
            ];
            let mut skip_next = false;
            let mut capture_next = false;
            let mut after_sep = false;
            for &arg in args {
                if skip_next {
                    skip_next = false;
                    if capture_next {
                        capture_next = false;
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                    }
                    continue;
                }
                if !after_sep && arg == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep && arg.starts_with('-') && arg != "-" {
                    if matches!(arg, "-i" | "--input") {
                        skip_next = true;
                        capture_next = true;
                        continue;
                    }
                    if let Some(val) = arg
                        .strip_prefix("--input=")
                        .or_else(|| (arg.starts_with("-i") && arg.len() > 2).then(|| &arg[2..]))
                    {
                        if literal_or_tilde_path(val) {
                            files.push(val);
                        }
                        continue;
                    }
                    if VALUED.contains(&arg) {
                        skip_next = true;
                        continue;
                    }
                    continue;
                }
                if literal_path(arg) {
                    files.push(arg);
                }
            }
        }
        "psql" => {
            const VALUED: &[&str] = &[
                "-h",
                "--host",
                "-p",
                "--port",
                "-U",
                "--username",
                "-d",
                "--dbname",
                "-c",
                "--command",
                "-o",
                "--output",
                "-L",
                "--log-file",
                "-v",
                "--set",
                "--variable",
                "-F",
                "--field-separator",
                "-R",
                "--record-separator",
                "-P",
                "--pset",
                "-T",
                "--table-attr",
            ];
            let mut skip_next = false;
            let mut capture_next = false;
            for &arg in args {
                if skip_next {
                    skip_next = false;
                    if capture_next {
                        capture_next = false;
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                    }
                    continue;
                }
                if arg == "--" {
                    break;
                }
                if matches!(arg, "-f" | "--file") {
                    skip_next = true;
                    capture_next = true;
                    continue;
                }
                if let Some(val) = arg
                    .strip_prefix("--file=")
                    .or_else(|| (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..]))
                {
                    if literal_or_tilde_path(val) {
                        files.push(val);
                    }
                    continue;
                }
                if VALUED.contains(&arg) {
                    skip_next = true;
                    continue;
                }
            }
        }
        "sqlite3" => {
            const VALUED: &[&str] = &["-separator", "-newline", "-nullvalue", "-cmd"];
            let mut skip_next = false;
            let mut capture_next = false;
            let mut saw_db = false;
            let mut after_sep = false;
            for &arg in args {
                if skip_next {
                    skip_next = false;
                    if capture_next {
                        capture_next = false;
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                    }
                    continue;
                }
                if !after_sep && arg == "--" {
                    after_sep = true;
                    continue;
                }
                if !after_sep && arg.starts_with('-') && arg != "-" {
                    if arg == "-init" {
                        skip_next = true;
                        capture_next = true;
                        continue;
                    }
                    if VALUED.contains(&arg) {
                        skip_next = true;
                        continue;
                    }
                    continue;
                }
                if !saw_db {
                    saw_db = true;
                    if arg != ":memory:" && arg != "-" && literal_path(arg) {
                        files.push(arg);
                    }
                }
            }
        }
        "mysql" => {
            for (i, &arg) in args.iter().enumerate() {
                if matches!(arg, "--defaults-file" | "--defaults-extra-file") {
                    if let Some(&val) = args.get(i + 1)
                        && literal_or_tilde_path(val)
                    {
                        files.push(val);
                    }
                } else if let Some(val) = arg
                    .strip_prefix("--defaults-file=")
                    .or_else(|| arg.strip_prefix("--defaults-extra-file="))
                    && literal_or_tilde_path(val)
                {
                    files.push(val);
                }
            }
        }
        "make" => {
            let mut skip_next = false;
            let mut capture_next = false;
            for &arg in args {
                if skip_next {
                    skip_next = false;
                    if capture_next {
                        capture_next = false;
                        if literal_or_tilde_path(arg) {
                            files.push(arg);
                        }
                    }
                    continue;
                }
                if arg == "--" {
                    break;
                }
                if matches!(arg, "-f" | "--file" | "--makefile") {
                    skip_next = true;
                    capture_next = true;
                    continue;
                }
                if let Some(val) = arg
                    .strip_prefix("--file=")
                    .or_else(|| arg.strip_prefix("--makefile="))
                    .or_else(|| (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..]))
                {
                    if literal_or_tilde_path(val) {
                        files.push(val);
                    }
                    continue;
                }
                if matches!(
                    arg,
                    "-C" | "--directory" | "-I" | "--include-dir" | "-j" | "--jobs"
                ) {
                    skip_next = true;
                }
            }
        }
        "git" => {
            let mut i = 0;
            let mut subcmd: Option<&'a str> = None;
            while i < args.len() {
                let arg = args[i];
                if matches!(
                    arg,
                    "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path"
                ) {
                    i += 2;
                    continue;
                }
                if arg.starts_with('-') {
                    i += 1;
                    continue;
                }
                subcmd = Some(arg);
                i += 1;
                break;
            }
            if let Some(cmd) = subcmd {
                let rest = &args[i..];
                match cmd {
                    "add" | "apply" | "hash-object" | "am" => {
                        let mut skip_next = false;
                        let mut after_sep = false;
                        for &arg in rest {
                            if skip_next {
                                skip_next = false;
                                continue;
                            }
                            if !after_sep && arg == "--" {
                                after_sep = true;
                                continue;
                            }
                            if !after_sep && arg.starts_with('-') && arg != "-" {
                                if matches!(arg, "--directory" | "--exclude" | "-p" | "--chmod") {
                                    skip_next = true;
                                }
                                continue;
                            }
                            if literal_path(arg) {
                                files.push(arg);
                            }
                        }
                    }
                    "grep" => {
                        let mut skip_next = false;
                        let mut capture_next = false;
                        for &arg in rest {
                            if skip_next {
                                skip_next = false;
                                if capture_next {
                                    capture_next = false;
                                    if literal_or_tilde_path(arg) {
                                        files.push(arg);
                                    }
                                }
                                continue;
                            }
                            if matches!(arg, "-f" | "--file") {
                                skip_next = true;
                                capture_next = true;
                            } else if let Some(val) = arg.strip_prefix("--file=").or_else(|| {
                                (arg.starts_with("-f") && arg.len() > 2).then(|| &arg[2..])
                            }) && literal_or_tilde_path(val)
                            {
                                files.push(val);
                            } else if matches!(arg, "-e" | "-m" | "-A" | "-B" | "-C") {
                                skip_next = true;
                            }
                        }
                    }
                    "diff" => {
                        let no_index = rest.contains(&"--no-index");
                        let mut after_sep = false;
                        for &arg in rest {
                            if arg == "--" {
                                after_sep = true;
                                continue;
                            }
                            if (no_index || after_sep) && !arg.starts_with('-') && literal_path(arg)
                            {
                                files.push(arg);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        "tar" => {
            let mut create = false;
            let mut extract_or_list = false;
            let mut archive: Option<&'a str> = None;
            let mut list_files: Vec<&'a str> = Vec::new();
            let mut members: Vec<&'a str> = Vec::new();
            let mut after_sep = false;
            let mut i = 0;
            while i < args.len() {
                let arg = args[i];
                if !after_sep && arg == "--" {
                    after_sep = true;
                    i += 1;
                    continue;
                }
                if !after_sep && arg.starts_with("--") {
                    if arg == "--create" {
                        create = true;
                    } else if matches!(arg, "--extract" | "--get" | "--list") {
                        extract_or_list = true;
                    } else if arg == "--file" {
                        archive = args.get(i + 1).copied();
                        i += 2;
                        continue;
                    } else if let Some(val) = arg.strip_prefix("--file=") {
                        archive = Some(val);
                    } else if matches!(arg, "--files-from" | "--exclude-from") {
                        if let Some(&val) = args.get(i + 1)
                            && literal_or_tilde_path(val)
                        {
                            list_files.push(val);
                        }
                        i += 2;
                        continue;
                    } else if let Some(val) = arg
                        .strip_prefix("--files-from=")
                        .or_else(|| arg.strip_prefix("--exclude-from="))
                    {
                        if literal_or_tilde_path(val) {
                            list_files.push(val);
                        }
                    } else if matches!(arg, "--directory" | "--exclude" | "--transform") {
                        i += 2;
                        continue;
                    }
                    i += 1;
                    continue;
                }
                if !after_sep && arg.starts_with('-') && arg != "-" {
                    let flags = &arg[1..];
                    let mut consumed_next = false;
                    for (pos, ch) in flags.char_indices() {
                        match ch {
                            'c' => create = true,
                            'x' => extract_or_list = true,
                            't' => {
                                let tail = &flags[pos + 1..];
                                if tail.starts_with(['/', '.', '~']) {
                                    if literal_or_tilde_path(tail) {
                                        list_files.push(tail);
                                    }
                                    break;
                                }
                                extract_or_list = true;
                            }
                            'f' => {
                                let tail = &flags[pos + 1..];
                                if tail.is_empty() {
                                    archive = args.get(i + 1).copied();
                                    consumed_next = true;
                                } else {
                                    archive = Some(tail);
                                }
                                break;
                            }
                            'T' | 'X' => {
                                let tail = &flags[pos + 1..];
                                let val = if tail.is_empty() {
                                    consumed_next = true;
                                    args.get(i + 1).copied()
                                } else {
                                    Some(tail)
                                };
                                if let Some(v) = val
                                    && literal_or_tilde_path(v)
                                {
                                    list_files.push(v);
                                }
                                break;
                            }
                            'C' | 'b' | 'V' | 'L' | 'K' | 'N' => {
                                if flags[pos + 1..].is_empty() {
                                    consumed_next = true;
                                }
                                break;
                            }
                            _ => {}
                        }
                    }
                    i += if consumed_next { 2 } else { 1 };
                    continue;
                }
                if literal_path(arg) {
                    members.push(arg);
                }
                i += 1;
            }
            files.extend(list_files);
            if extract_or_list && !create {
                if let Some(a) = archive
                    && literal_or_tilde_path(a)
                {
                    files.push(a);
                }
            } else if create {
                files.extend(members);
            }
        }
        _ => {}
    }
    files
}

fn file_flag_prev_value_option(program: &str, ch: char) -> bool {
    match program {
        "grep" | "egrep" | "fgrep" | "rg" => matches!(ch, 'e' | 'm' | 'A' | 'B' | 'C'),
        "sed" => ch == 'e',
        "awk" | "gawk" | "mawk" | "nawk" => matches!(ch, 'v' | 'F' | 'e' | 'i' | 'E'),
        _ => false,
    }
}

fn cluster_takes_file_value(program: &str, arg: &str) -> bool {
    let Some(cluster) = arg.strip_prefix('-') else {
        return false;
    };
    if cluster.is_empty() || cluster.starts_with('-') {
        return false;
    }
    for (at, ch) in cluster.char_indices() {
        if ch == 'f' {
            return at + ch.len_utf8() == cluster.len();
        }
        if file_flag_prev_value_option(program, ch) {
            return false;
        }
    }
    false
}

fn attached_file_flag_value<'a>(program: &str, arg: &'a str) -> Option<&'a str> {
    if let Some(value) = arg.strip_prefix("--file=") {
        return (!value.is_empty()).then_some(value);
    }
    let cluster = arg.strip_prefix('-')?;
    if cluster.is_empty() || cluster.starts_with('-') {
        return None;
    }
    for (at, ch) in cluster.char_indices() {
        if ch == 'f' {
            let rest = &cluster[at + ch.len_utf8()..];
            return (!rest.is_empty()).then_some(rest);
        }
        if file_flag_prev_value_option(program, ch) {
            return None;
        }
    }
    None
}

fn normalize_awk_var_value(val: &str) -> String {
    if let Some(rest) = val
        .strip_prefix("$HOME/")
        .or_else(|| val.strip_prefix("${HOME}/"))
    {
        return format!("~/{rest}");
    }
    if val == "$HOME" || val == "${HOME}" {
        return "~".to_string();
    }
    val.to_string()
}

/// Extract literal, class-glob, parenthesized-concatenated, and `-v`/`BEGIN`-variable
/// `getline [var] < expr` file paths from `awk` / `gawk` invocations
/// (#30136 residuals #1 & #2, `V1-H1`, `V1-H2`, `V1-H4`).
pub(crate) fn awk_getline_read_paths(args: &[&str]) -> Vec<String> {
    let mut vars: Vec<(&str, String)> = Vec::new();
    let mut program_texts: Vec<&str> = Vec::new();
    let mut has_script_option = false;
    let mut after_double_dash = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i];
        if !after_double_dash {
            if arg == "--" {
                // POSIX/GNU `awk -- 'script' [files...]`: `--` ends options
                // and the next positional argument is the AWK program (`H865-02`).
                after_double_dash = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-v" | "--assign") {
                if let Some(assign) = args.get(i + 1)
                    && let Some((name, val)) = assign.split_once('=')
                    && !name.is_empty()
                {
                    vars.push((name, normalize_awk_var_value(val)));
                }
                i += 2;
                continue;
            }
            if let Some(assign) = arg.strip_prefix("--assign=") {
                if let Some((name, val)) = assign.split_once('=')
                    && !name.is_empty()
                {
                    vars.push((name, normalize_awk_var_value(val)));
                }
                i += 1;
                continue;
            }
            if let Some(assign) = arg.strip_prefix("-v")
                && !assign.is_empty()
                && let Some((name, val)) = assign.split_once('=')
                && !name.is_empty()
            {
                vars.push((name, normalize_awk_var_value(val)));
                i += 1;
                continue;
            }
            if matches!(arg, "-f" | "--file") || arg.starts_with("--file=") {
                has_script_option = true;
                i += if matches!(arg, "-f" | "--file") { 2 } else { 1 };
                continue;
            }
            if let Some(file_tail) = arg.strip_prefix("-f")
                && !file_tail.is_empty()
            {
                has_script_option = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-e" | "--source") {
                has_script_option = true;
                if let Some(expr) = args.get(i + 1) {
                    program_texts.push(expr);
                }
                i += 2;
                continue;
            }
            if let Some(expr) = arg.strip_prefix("--source=") {
                has_script_option = true;
                program_texts.push(expr);
                i += 1;
                continue;
            }
            if let Some(expr) = arg.strip_prefix("-e")
                && !expr.is_empty()
            {
                has_script_option = true;
                program_texts.push(expr);
                i += 1;
                continue;
            }
            if matches!(arg, "-E" | "--exec") || arg.starts_with("--exec=") {
                has_script_option = true;
                i += if matches!(arg, "-E" | "--exec") { 2 } else { 1 };
                continue;
            }
            if matches!(arg, "-F" | "--field-separator" | "-i" | "--include") {
                i += 2;
                continue;
            }
            if arg.starts_with('-') {
                i += 1;
                continue;
            }
        }
        if !has_script_option && program_texts.is_empty() {
            program_texts.push(arg);
        }
        i += 1;
    }

    let mut out = Vec::new();
    for script in program_texts {
        let mut script_vars: Vec<(String, String)> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), v.clone()))
            .collect();
        collect_awk_literal_assignments(script, &mut script_vars);
        for path in awk_getline_expr_files(script, &script_vars) {
            if literal_or_tilde_or_class_glob_path(&path) && !out.contains(&path) {
                out.push(path);
            }
        }
    }
    out
}

/// Normalize an awk variable or array slot (`p[1]`, `p["k"]`, `f`) so
/// assignments and references share the same lookup key.
fn normalize_awk_var_key(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Some((base, rest)) = trimmed.split_once('[')
        && let Some(inner) = rest.strip_suffix(']')
    {
        let key = inner.trim().trim_matches('"');
        format!("{}[{key}]", base.trim())
    } else {
        trimmed.to_string()
    }
}

/// Parse an awk variable or array slot starting at `pos`: `ident` or
/// `ident[expr]`. Returns `(normalized_key, end_pos)`.
fn parse_awk_var_or_array(script: &str, pos: usize) -> Option<(String, usize)> {
    let bytes = script.as_bytes();
    let is_ident_start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = pos;
    if i >= bytes.len() || !is_ident_start(bytes[i]) {
        return None;
    }
    let start = i;
    while i < bytes.len() && is_ident(bytes[i]) {
        i += 1;
    }
    let name = &script[start..i];
    let mut j = i;
    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
        j += 1;
    }
    if bytes.get(j) == Some(&b'[') {
        let mut k = j + 1;
        let mut in_quote = false;
        while k < bytes.len() {
            match bytes[k] {
                b'\\' if in_quote => {
                    k = (k + 2).min(bytes.len());
                }
                b'"' => {
                    in_quote = !in_quote;
                    k += 1;
                }
                b']' if !in_quote => {
                    let raw = format!("{name}[{}]", &script[j + 1..k]);
                    return Some((normalize_awk_var_key(&raw), k + 1));
                }
                _ => k += 1,
            }
        }
        return None;
    }
    Some((name.to_string(), i))
}

/// Collect simple `var = expr` and `arr[idx] = expr` assignments outside
/// quotes/comments inside an awk script (covers `BEGIN{f=...}`, `p[1]=...`,
/// `ENVIRON["HOME"]`, parenthesized concatenation, and `sprintf(...)`).
fn collect_awk_literal_assignments(script: &str, vars: &mut Vec<(String, String)>) {
    let bytes = script.as_bytes();
    let is_ident_start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b if is_ident_start(b) && (i == 0 || !is_ident(bytes[i - 1])) => {
                let Some((key, var_end)) = parse_awk_var_or_array(script, i) else {
                    i += 1;
                    continue;
                };
                if key.starts_with("ENVIRON[") {
                    i = var_end;
                    continue;
                }
                let mut j = var_end;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if j < bytes.len() && bytes[j] == b'=' && bytes.get(j + 1) != Some(&b'=') {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if let Some((val, end)) = eval_awk_string_expr(script, j, vars, 0)
                        && !val.is_empty()
                    {
                        vars.retain(|(existing, _)| existing != &key);
                        vars.push((key, val));
                        i = end;
                        continue;
                    }
                }
                i = var_end;
            }
            _ => i += 1,
        }
    }
}

fn parse_awk_double_quoted(script: &str, start_quote: usize) -> Option<(String, usize)> {
    let bytes = script.as_bytes();
    if bytes.get(start_quote) != Some(&b'"') {
        return None;
    }
    let mut out = String::new();
    let mut i = start_quote + 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => return Some((out, i + 1)),
            b'\\' => {
                let &esc = bytes.get(i + 1)?;
                match esc {
                    b'\\' | b'"' | b'/' => {
                        out.push(esc as char);
                        i += 2;
                    }
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b'b' => {
                        out.push('\x08');
                        i += 2;
                    }
                    b'f' => {
                        out.push('\x0c');
                        i += 2;
                    }
                    b'a' => {
                        out.push('\x07');
                        i += 2;
                    }
                    b'v' => {
                        out.push('\x0b');
                        i += 2;
                    }
                    b'x' => {
                        // AWK `\xHH` hex escape (1 or 2 hex digits; `H865-03`).
                        let mut j = i + 2;
                        let mut val = 0u8;
                        let mut count = 0usize;
                        while count < 2 && j < bytes.len() {
                            let d = match bytes[j] {
                                b'0'..=b'9' => bytes[j] - b'0',
                                b'a'..=b'f' => bytes[j] - b'a' + 10,
                                b'A'..=b'F' => bytes[j] - b'A' + 10,
                                _ => break,
                            };
                            val = (val << 4) | d;
                            j += 1;
                            count += 1;
                        }
                        if count == 0 {
                            out.push('x');
                        } else {
                            out.push(val as char);
                        }
                        i = j;
                    }
                    b'0'..=b'7' => {
                        // AWK `\OOO` octal escape (1..=3 octal digits; `H865-03`).
                        let mut j = i + 1;
                        let mut val = 0u32;
                        let mut count = 0usize;
                        while count < 3 && j < bytes.len() && matches!(bytes[j], b'0'..=b'7') {
                            val = (val << 3) | u32::from(bytes[j] - b'0');
                            j += 1;
                            count += 1;
                        }
                        if let Some(ch) = char::from_u32(val & 0xFF) {
                            out.push(ch);
                        }
                        i = j;
                    }
                    other => {
                        out.push(other as char);
                        i += 2;
                    }
                }
            }
            _ => {
                let ch = script[i..].chars().next()?;
                out.push(ch);
                i += ch.len_utf8();
            }
        }
    }
    None
}

/// Format an awk `sprintf(fmt, args...)` call with evaluated string arguments.
fn format_awk_sprintf(fmt: &str, args: &[String]) -> String {
    let mut out = String::new();
    let mut chars = fmt.chars().peekable();
    let mut arg_idx = 0usize;
    while let Some(ch) = chars.next() {
        if ch != '%' {
            out.push(ch);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            out.push('%');
            continue;
        }
        // Skip optional width/precision flags (`-`, `+`, digits, `.`).
        while let Some(&c) = chars.peek() {
            if matches!(c, '-' | '+' | ' ' | '#' | '.' | '0'..='9') {
                chars.next();
            } else {
                break;
            }
        }
        if let Some(spec) = chars.next()
            && let Some(arg) = args.get(arg_idx)
        {
            match spec {
                's' | 'd' | 'i' | 'u' | 'x' | 'X' | 'o' | 'f' | 'g' | 'e' => {
                    out.push_str(arg);
                }
                'c' => {
                    if let Ok(code) = arg.parse::<u32>()
                        && let Some(c) = char::from_u32(code)
                    {
                        out.push(c);
                    } else if let Some(c) = arg.chars().next() {
                        out.push(c);
                    }
                }
                _ => {}
            }
            arg_idx += 1;
        }
    }
    out
}

/// Evaluate an awk string expression composed of double-quoted literals,
/// parenthesized sub-expressions, whitespace concatenation, `sprintf(...)`,
/// `ENVIRON["HOME"]`, and known scalar or array variables (`f`, `p[1]`).
fn eval_awk_string_expr(
    script: &str,
    pos: usize,
    vars: &[(String, String)],
    depth: usize,
) -> Option<(String, usize)> {
    if depth > 8 {
        return None;
    }
    let bytes = script.as_bytes();
    let is_ident_start = |b: u8| b.is_ascii_alphabetic() || b == b'_';
    let mut i = pos;
    let mut result = String::new();
    let mut saw_part = false;
    loop {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'"' => {
                let (lit, end) = parse_awk_double_quoted(script, i)?;
                result.push_str(&lit);
                saw_part = true;
                i = end;
            }
            b'(' => {
                let (inner, mut end) = eval_awk_string_expr(script, i + 1, vars, depth + 1)?;
                while end < bytes.len() && matches!(bytes[end], b' ' | b'\t') {
                    end += 1;
                }
                if bytes.get(end) != Some(&b')') {
                    return None;
                }
                result.push_str(&inner);
                saw_part = true;
                i = end + 1;
            }
            b if is_ident_start(b) => {
                // `sprintf(fmt, arg1, arg2, ...)`
                if bytes[i..].starts_with(b"sprintf") {
                    let mut j = i + 7;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if bytes.get(j) == Some(&b'(') {
                        j += 1;
                        let mut parts = Vec::new();
                        loop {
                            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                                j += 1;
                            }
                            if bytes.get(j) == Some(&b')') {
                                j += 1;
                                break;
                            }
                            let (val, next) = eval_awk_string_expr(script, j, vars, depth + 1)?;
                            parts.push(val);
                            j = next;
                            while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                                j += 1;
                            }
                            match bytes.get(j) {
                                Some(b',') => j += 1,
                                Some(b')') => {
                                    j += 1;
                                    break;
                                }
                                _ => return None,
                            }
                        }
                        if let Some((fmt, rest)) = parts.split_first() {
                            result.push_str(&format_awk_sprintf(fmt, rest));
                            saw_part = true;
                            i = j;
                            continue;
                        }
                        return None;
                    }
                }
                let (key, end) = parse_awk_var_or_array(script, i)?;
                if key == "getline" {
                    break;
                }
                if key == "ENVIRON[HOME]" {
                    result.push_str("/home/user");
                    saw_part = true;
                    i = end;
                    continue;
                }
                if let Some((_, val)) = vars.iter().rev().find(|(name, _)| name == &key) {
                    result.push_str(val);
                    saw_part = true;
                    i = end;
                    continue;
                }
                return None;
            }
            _ => break,
        }
    }
    saw_part.then_some((result, i))
}

/// Extract literal file paths read by a shell command string constructed
/// inside awk (`expr | getline` or `system(expr)`).
fn awk_shell_command_read_paths(cmd: &str) -> Vec<String> {
    let mut out = Vec::new();
    for segment in cmd.split([';', '|', '&', '\n']) {
        let words: Vec<&str> = segment
            .split_whitespace()
            .map(|w| w.trim_matches(['"', '\'']))
            .filter(|w| !w.is_empty())
            .collect();
        // Skip leading POSIX env assignments (`FOO=1 cat /etc/shadow`; `H865-03`).
        let mut idx = 0usize;
        while idx < words.len() && super::wrappers::is_shell_env_assignment(words[idx]) {
            idx += 1;
        }
        let slice = &words[idx..];
        if slice.is_empty() {
            continue;
        }
        // Unwrap transparent wrappers (`env`, `command`, `timeout`, `sudo`, …).
        let views: Vec<super::wrappers::WordView<'_>> = slice
            .iter()
            .map(|&value| super::wrappers::WordView {
                value,
                literal: true,
            })
            .collect();
        let resolved = super::wrappers::resolve(&views);
        let prog_idx = match resolved.payload {
            super::wrappers::Payload::Program(p) => p,
            _ => 0,
        };
        let Some((&raw_prog, rest)) = slice.get(prog_idx..).and_then(|s| s.split_first()) else {
            continue;
        };
        let prog = super::wrappers::canonical_program_name(raw_prog);
        if is_file_reader(&prog) {
            for file in reader_operands(&prog, rest) {
                if literal_or_tilde_or_class_glob_path(file) && !out.contains(&file.to_string()) {
                    out.push(file.to_string());
                }
            }
        }
    }
    out
}

/// Evaluate the awk string expression ending right before a `|` pipe operator.
fn parse_awk_expr_before_pipe(
    script: &str,
    pipe_pos: usize,
    vars: &[(String, String)],
) -> Option<String> {
    let bytes = script.as_bytes();
    let mut start = pipe_pos;
    let mut paren_depth = 0usize;
    let mut bracket_depth = 0usize;
    let mut in_quote = false;
    while start > 0 {
        let b = bytes[start - 1];
        if b == b'"' && (start < 2 || bytes[start - 2] != b'\\') {
            in_quote = !in_quote;
            start -= 1;
            continue;
        }
        if !in_quote {
            match b {
                b')' => paren_depth += 1,
                b'(' => {
                    if paren_depth == 0 {
                        break;
                    }
                    paren_depth -= 1;
                }
                b']' => bracket_depth += 1,
                b'[' => {
                    if bracket_depth == 0 {
                        break;
                    }
                    bracket_depth -= 1;
                }
                b';' | b'{' | b'}' | b'\n' | b',' | b'?' | b':'
                    if paren_depth == 0 && bracket_depth == 0 =>
                {
                    break;
                }
                b'&' if paren_depth == 0
                    && bracket_depth == 0
                    && start >= 2
                    && bytes[start - 2] == b'&' =>
                {
                    break;
                }
                b'|' if paren_depth == 0
                    && bracket_depth == 0
                    && start >= 2
                    && bytes[start - 2] == b'|' =>
                {
                    break;
                }
                _ => {}
            }
        }
        start -= 1;
    }
    while start < pipe_pos && matches!(bytes[start], b' ' | b'\t') {
        start += 1;
    }
    let (val, end) = eval_awk_string_expr(script, start, vars, 0)?;
    let trailing = script[end..pipe_pos].trim();
    trailing.is_empty().then_some(val)
}

/// Skip an optional POSIX AWK `getline` target: a variable/array (`x`, `a[1]`)
/// OR a field expression (`$0`, `$1`, `$n`, `$(expr)`; `B873-04`).
fn skip_awk_getline_target(script: &str, pos: usize) -> usize {
    let bytes = script.as_bytes();
    if let Some((_, next)) = parse_awk_var_or_array(script, pos) {
        return next;
    }
    if bytes.get(pos) == Some(&b'$') {
        let mut j = pos + 1;
        while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
            j += 1;
        }
        if bytes.get(j) == Some(&b'(') {
            let mut depth = 1usize;
            j += 1;
            while j < bytes.len() && depth > 0 {
                match bytes[j] {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                j += 1;
            }
            return j;
        }
        if let Some((_, next)) = parse_awk_var_or_array(script, j) {
            return next;
        }
        if j < bytes.len() && bytes[j].is_ascii_digit() {
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            return j;
        }
    }
    pos
}

fn awk_getline_expr_files(script: &str, vars: &[(String, String)]) -> Vec<String> {
    let bytes = script.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b's' if bytes[i..].starts_with(b"system")
                && (i == 0 || !is_ident(bytes[i - 1]))
                && bytes.get(i + 6).is_none_or(|&b| !is_ident(b)) =>
            {
                let mut j = i + 6;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes.get(j) == Some(&b'(')
                    && let Some((cmd, end)) = eval_awk_string_expr(script, j + 1, vars, 0)
                {
                    for path in awk_shell_command_read_paths(&cmd) {
                        if !files.contains(&path) {
                            files.push(path);
                        }
                    }
                    i = end;
                    continue;
                }
                i += 6;
            }
            b'|' if bytes.get(i + 1) != Some(&b'|') => {
                let mut j = i + 1;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                if bytes[j..].starts_with(b"getline")
                    && bytes.get(j + 7).is_none_or(|&b| !is_ident(b))
                    && let Some(cmd) = parse_awk_expr_before_pipe(script, i, vars)
                {
                    for path in awk_shell_command_read_paths(&cmd) {
                        if !files.contains(&path) {
                            files.push(path);
                        }
                    }
                }
                i += 1;
            }
            b'g' if bytes[i..].starts_with(b"getline")
                && (i == 0 || !is_ident(bytes[i - 1]))
                && bytes.get(i + 7).is_none_or(|&b| !is_ident(b)) =>
            {
                let mut j = i + 7;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                let next = skip_awk_getline_target(script, j);
                if next != j {
                    j = next;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                }
                if j < bytes.len()
                    && bytes[j] == b'<'
                    && !matches!(bytes.get(j + 1), Some(b'=' | b'<'))
                    && let Some((path, end)) = eval_awk_string_expr(script, j + 1, vars, 0)
                {
                    if literal_or_tilde_or_class_glob_path(&path) && !files.contains(&path) {
                        files.push(path);
                    }
                    i = end;
                    continue;
                }
                i += 7;
            }
            _ => i += 1,
        }
    }
    files
}

/// Extract literal double-quoted file operands from `awk` `getline [var] < "file"`
/// outside strings and comments.
fn awk_getline_files(script: &str) -> Vec<&str> {
    let bytes = script.as_bytes();
    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'#' => {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'"' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            }
            b'g' if bytes[i..].starts_with(b"getline")
                && (i == 0 || !is_ident(bytes[i - 1]))
                && bytes.get(i + 7).is_none_or(|&b| !is_ident(b)) =>
            {
                let mut j = i + 7;
                while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                    j += 1;
                }
                // Optional target variable or field (`getline line < "file"`,
                // `getline $0 < "file"`; `B873-04`).
                let next = skip_awk_getline_target(script, j);
                if next != j {
                    j = next;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                }
                if j < bytes.len()
                    && bytes[j] == b'<'
                    && !matches!(bytes.get(j + 1), Some(b'=' | b'<'))
                {
                    j += 1;
                    while j < bytes.len() && matches!(bytes[j], b' ' | b'\t') {
                        j += 1;
                    }
                    if j < bytes.len() && bytes[j] == b'"' {
                        let start = j + 1;
                        let mut end = start;
                        let mut escaped = false;
                        while end < bytes.len() {
                            if bytes[end] == b'\\' {
                                escaped = true;
                                break;
                            }
                            if bytes[end] == b'"' {
                                break;
                            }
                            end += 1;
                        }
                        if !escaped && end < bytes.len() && bytes[end] == b'"' {
                            let path = &script[start..end];
                            if literal_or_tilde_or_class_glob_path(path) {
                                files.push(path);
                            }
                            i = end + 1;
                            continue;
                        }
                    }
                }
                i += 7;
            }
            _ => i += 1,
        }
    }
    files
}

/// Extract literal file operands from `sed` `r`/`R`/`w`/`W` commands (and
/// `s///w file` flags) at command position, skipping substitution bodies and
/// regex addresses so normal `sed` scripts do not false-positive.
fn sed_rw_files(script: &str) -> Vec<&str> {
    let bytes = script.as_bytes();
    let mut files = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        // Skip command separators and whitespace.
        while i < bytes.len()
            && matches!(bytes[i], b' ' | b'\t' | b'\r' | b'\n' | b';' | b'{' | b'}')
        {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        if bytes[i] == b'#' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Skip optional address range (at most two addresses separated by `,`).
        for addr_idx in 0..2 {
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if i >= bytes.len() {
                break;
            }
            if bytes[i].is_ascii_digit() || bytes[i] == b'$' {
                i += 1;
                while i < bytes.len()
                    && (bytes[i].is_ascii_digit() || matches!(bytes[i], b'+' | b'~'))
                {
                    i += 1;
                }
            } else if bytes[i] == b'/' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == b'/' {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else if bytes[i] == b'\\' && i + 1 < bytes.len() && bytes[i + 1].is_ascii() {
                let delim = bytes[i + 1];
                i += 2;
                while i < bytes.len() {
                    if bytes[i] == b'\\' {
                        i = (i + 2).min(bytes.len());
                    } else if bytes[i] == delim {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
            } else {
                break;
            }
            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                i += 1;
            }
            if addr_idx == 0 && i < bytes.len() && bytes[i] == b',' {
                i += 1;
                continue;
            }
            break;
        }
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'!') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let cmd = bytes[i];
        i += 1;
        match cmd {
            b'r' | b'R' | b'w' | b'W'
                if bytes
                    .get(i)
                    .is_some_and(|&b| matches!(b, b' ' | b'\t' | b'/' | b'.')) =>
            {
                while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                    i += 1;
                }
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r' | b';' | b'}') {
                    i += 1;
                }
                let path = script[start..i].trim_end();
                if literal_path(path) {
                    files.push(path);
                }
                continue;
            }
            b's' | b'y' => {
                let Some(&delim) = bytes.get(i) else {
                    break;
                };
                if !delim.is_ascii() || matches!(delim, b'\n' | b'\r') {
                    continue;
                }
                i += 1;
                for _ in 0..2 {
                    while i < bytes.len() {
                        if bytes[i] == b'\\' {
                            i = (i + 2).min(bytes.len());
                        } else if bytes[i] == delim {
                            i += 1;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                }
                if cmd == b's' {
                    while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r' | b';' | b'}') {
                        if bytes[i] == b'w' || bytes[i] == b'W' {
                            i += 1;
                            while i < bytes.len() && matches!(bytes[i], b' ' | b'\t') {
                                i += 1;
                            }
                            let start = i;
                            while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r') {
                                i += 1;
                            }
                            let path = script[start..i].trim_end();
                            if literal_path(path) {
                                files.push(path);
                            }
                            break;
                        }
                        i += 1;
                    }
                    continue;
                }
            }
            b'a' | b'i' | b'c' => {
                while i < bytes.len() {
                    if bytes[i] == b'\n' {
                        let escaped = i > 0 && bytes[i - 1] == b'\\';
                        i += 1;
                        if !escaped {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            _ => {}
        }
        while i < bytes.len() && !matches!(bytes[i], b'\n' | b'\r' | b';' | b'{' | b'}') {
            i += 1;
        }
    }
    files
}

/// Candidate file paths read by `find <roots> [-name|-path <pat>] -exec <reader> {}`.
/// Returns empty when `find` does not invoke a reader program via `-exec*`/`-ok*`.
pub(crate) fn find_exec_read_paths(args: &[&str]) -> Vec<String> {
    let mut has_reader_exec = false;
    let mut name_pats: Vec<&str> = Vec::new();
    let mut path_pats: Vec<&str> = Vec::new();
    let mut roots: Vec<&str> = Vec::new();
    let mut in_roots = true;
    let mut skip_root_flag_val = false;
    let mut i = 0usize;
    while i < args.len() {
        let word = args[i];
        if in_roots {
            if skip_root_flag_val {
                skip_root_flag_val = false;
                i += 1;
                continue;
            }
            if word == "-D" {
                skip_root_flag_val = true;
                i += 1;
                continue;
            }
            if matches!(word, "-L" | "-P" | "-H" | "-O0" | "-O1" | "-O2" | "-O3")
                || word.starts_with("-D")
            {
                i += 1;
                continue;
            }
            if word.starts_with('-') || matches!(word, "(" | "!" | ")") {
                in_roots = false;
            } else {
                roots.push(word);
                i += 1;
                continue;
            }
        }
        if matches!(word, "-exec" | "-execdir" | "-ok" | "-okdir") {
            let cmd_start = i + 1;
            let mut j = cmd_start;
            while j < args.len() && !matches!(args[j], ";" | "+") {
                j += 1;
            }
            let mut inner = &args[cmd_start..j];
            while inner
                .first()
                .is_some_and(|w| super::wrappers::is_shell_env_assignment(w))
            {
                inner = &inner[1..];
            }
            if !inner.is_empty() {
                let views: Vec<super::wrappers::WordView<'_>> = inner
                    .iter()
                    .map(|&value| super::wrappers::WordView {
                        value,
                        literal: true,
                    })
                    .collect();
                let res = super::wrappers::resolve(&views);
                let prog_idx = match res.payload {
                    super::wrappers::Payload::Program(p) => Some(p),
                    _ => None,
                };
                if let Some(p) = prog_idx
                    && let Some(&prog_word) = inner.get(p)
                {
                    let base = super::wrappers::canonical_program_name(prog_word);
                    if is_file_reader(&base) || matches!(base.as_str(), "tar" | "zip") {
                        has_reader_exec = true;
                    }
                }
            }
            i = j + 1;
            continue;
        }
        if matches!(word, "-name" | "-iname") {
            if let Some(&pat) = args.get(i + 1) {
                name_pats.push(pat);
            }
            i += 2;
            continue;
        }
        if matches!(word, "-path" | "-ipath" | "-wholename" | "-iwholename") {
            if let Some(&pat) = args.get(i + 1) {
                path_pats.push(pat);
            }
            i += 2;
            continue;
        }
        let arity = super::wrappers::find_predicate_arity(word);
        if arity > 0 {
            i = (i + 1 + arity).min(args.len());
            continue;
        }
        i += 1;
    }
    if !has_reader_exec {
        return Vec::new();
    }
    if roots.is_empty() {
        roots.push(".");
    }
    let mut out = Vec::new();
    for pat in &path_pats {
        if !pat.is_empty() && !pat.starts_with('-') {
            out.push((*pat).to_string());
        }
    }
    for root in roots {
        if !name_pats.is_empty() {
            for pat in &name_pats {
                if !pat.is_empty() && !pat.starts_with('-') {
                    if root == "/" {
                        out.push(format!("/{pat}"));
                    } else {
                        out.push(format!("{}/{pat}", root.trim_end_matches('/')));
                    }
                }
            }
        } else if path_pats.is_empty() {
            if root == "/" {
                out.push("/*".to_string());
            } else {
                out.push(format!("{}/*", root.trim_end_matches('/')));
            }
        }
    }
    out
}

/// The script file an interpreter runs: its first operand, when that is a
/// literal path with a script extension and no inline-code option came first.
pub(crate) fn interpreter_script<'a>(program: &str, args: &[&'a str]) -> Option<&'a str> {
    if !is_interpreter(program) {
        return None;
    }
    if matches!(program, "pwsh" | "powershell") {
        return exact_interpreter_script(program, args, args.len());
    }
    let mut iter = args.iter().copied().peekable();
    if matches!(program, "bun" | "deno") {
        // `deno run [flags] script.ts` / `bun run [flags] script.ts` / `bun script.ts`
        // Non-script subcommands (`deno eval`, `deno repl`, `bun test`, `bun install`)
        // must not return a subcommand word as a script.
        while let Some(&arg) = iter.peek() {
            if INLINE_OPTIONS.contains(&arg) {
                return None;
            }
            if arg.starts_with('-') {
                iter.next();
                continue;
            }
            if arg == "run" {
                iter.next();
                break;
            }
            if program == "deno" {
                return None;
            }
            // For `bun`, only a direct script path with a script extension counts.
            return (literal_path(arg) && has_script_extension(arg)).then_some(arg);
        }
    } else if program == "tsx"
        && let Some(&"watch") = iter.peek()
    {
        iter.next();
    }
    let mut skip_next = false;
    let mut after_sep = false;
    for arg in iter {
        if skip_next {
            skip_next = false;
            continue;
        }
        if !after_sep {
            if arg == "--" {
                after_sep = true;
                continue;
            }
            let is_inline = if arg == "-c" {
                // `-c` is inline code for Python (`python -c`), NOT syntax check
                // (`node -c`, `ruby -c`, `perl -c`) or config (`php -c`, `bun -c`, `deno -c`).
                is_python_interpreter(program)
            } else if program == "php" {
                matches!(arg, "-r" | "-B" | "-E" | "-F" | "-R" | "-a" | "-S")
                    || arg.starts_with("-r")
            } else {
                INLINE_OPTIONS.contains(&arg)
                    || arg == "-p"
                    || arg == "--print"
                    || arg.starts_with("--eval=")
                    || arg.starts_with("--print=")
            };
            if is_inline {
                return None;
            }
            let takes_value = match program {
                "php" => matches!(arg, "-d" | "-c" | "-z"),
                "ruby" => matches!(arg, "-I" | "-r" | "-E"),
                "perl" => matches!(arg, "-I" | "-M" | "-m"),
                "node" => matches!(
                    arg,
                    "-r" | "--require"
                        | "--import"
                        | "--loader"
                        | "--experimental-loader"
                        | "--conditions"
                        | "-C"
                        | "--env-file"
                        | "--env-file-if-exists"
                        | "--max-old-space-size"
                        | "--stack-size"
                        | "--input-type"
                ),
                _ if is_python_interpreter(program) => matches!(arg, "-W" | "-X"),
                _ => false,
            };
            if takes_value {
                skip_next = true;
                continue;
            }
            if arg.starts_with('-') {
                continue;
            }
        }
        return (literal_path(arg) && has_script_extension(arg)).then_some(arg);
    }
    None
}

/// Whether a `php -d <setting>` argument names a dangerous code-loading or
/// include/preload INI directive that can execute code during `php -l`.
fn php_d_is_unsafe(setting: &str) -> bool {
    let key = setting
        .split('=')
        .next()
        .unwrap_or(setting)
        .trim()
        .to_ascii_lowercase();
    key.is_empty()
        || [
            "auto_prepend_file",
            "auto_append_file",
            "extension",
            "zend_extension",
            "extension_dir",
            "include_path",
            "preload",
            "opcache.preload",
            "sendmail_path",
            "ffi.",
            "allow_url_include",
            "disable_functions",
            "open_basedir",
        ]
        .iter()
        .any(|bad| key == *bad || key.contains(bad))
}

/// Whether `program` invoked with literal `args` only parses / syntax-checks
/// its script operand(s) without executing user code (Bug 3c).
///
/// Supported fail-closed shapes:
/// - `node --check` / `node -c` ONLY with safe non-executing flags and NO
///   preload/eval/test/env-file flags (`-r`, `--require`, `--import`,
///   `--loader`, `--experimental-loader`, `-e`, `--eval`, `-p`, `--print`,
///   `--test`, `--env-file`, `--env-file-if-exists`);
/// - `python` / `python3` / versioned Python ONLY when `-I` or `-P` is present
///   alongside `-m py_compile` or `-m compileall -q` with only safe flags
///   (`-B`, `-O`, `-OO`, `-q`, `-s`, `-S`, `-u`); **NEVER without `-I`/`-P`**;
/// - `ruby -c` ONLY with safe syntax-check flags (NO `-r`/`-e`/`-E`/`-I`/`-C`);
/// - `php -l` / `php --syntax-check` ONLY with safe flags (NO `-r`/`-B`/`-E`/
///   `-F`/`-R`/`-a`/`-S`/`-c` and NO `-d auto_prepend_file`/`auto_append_file`/
///   extension/preload settings).
/// - **`perl -c` MUST ALWAYS return `false`** (Perl executes `BEGIN {}` /
///   `CHECK {}` / `use` blocks under `-c`).
pub fn interpreter_options_only_parse(program: &str, args: &[&str]) -> bool {
    let program = program
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(program)
        .to_ascii_lowercase();
    let program = program.strip_suffix(".exe").unwrap_or(&program);
    if program == "perl" {
        return false;
    }
    if program == "node" {
        let mut seen_check = false;
        let mut i = 0;
        while let Some(&arg) = args.get(i) {
            if arg == "--" {
                i += 1;
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            if arg == "-" {
                return false;
            }
            if matches!(arg, "--check" | "-c") {
                seen_check = true;
                i += 1;
                continue;
            }
            if matches!(
                arg,
                "--no-warnings"
                    | "--trace-warnings"
                    | "--use-strict"
                    | "--experimental-strip-types"
                    | "--no-experimental-strip-types"
                    | "--no-deprecation"
                    | "--throw-deprecation"
                    | "--trace-deprecation"
                    | "--enable-source-maps"
                    | "--preserve-symlinks"
                    | "--preserve-symlinks-main"
                    | "--input-type=module"
                    | "--input-type=commonjs"
                    | "--experimental-detect-module"
                    | "--no-experimental-detect-module"
            ) || arg.starts_with("--max-old-space-size=")
                || arg.starts_with("--stack-size=")
            {
                i += 1;
                continue;
            }
            if matches!(arg, "--max-old-space-size" | "--stack-size") {
                if args.get(i + 1).is_none() {
                    return false;
                }
                i += 2;
                continue;
            }
            if arg == "--input-type" {
                if !matches!(args.get(i + 1).copied(), Some("module" | "commonjs")) {
                    return false;
                }
                i += 2;
                continue;
            }
            // Any preload, eval, print, test, env-file, inspect, watch, or
            // unknown option fails closed.
            return false;
        }
        return seen_check
            && args
                .get(i)
                .is_some_and(|script| *script != "-" && literal_path(script));
    }
    if is_python_interpreter(program) {
        return !python_parse_only_scripts(program, args).is_empty();
    }
    if program == "ruby" {
        let mut seen_c = false;
        let mut i = 0;
        while let Some(&arg) = args.get(i) {
            if arg == "--" {
                i += 1;
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            if arg == "-" {
                return false;
            }
            if matches!(
                arg,
                "-W" | "-W0" | "-W1" | "-W2" | "--verbose" | "--disable-gems" | "--disable=gems"
            ) {
                i += 1;
                continue;
            }
            if !arg.starts_with("--")
                && arg.len() >= 2
                && arg[1..].chars().all(|ch| matches!(ch, 'c' | 'w' | 'v'))
            {
                if arg[1..].contains('c') {
                    seen_c = true;
                }
                i += 1;
                continue;
            }
            return false;
        }
        return seen_c
            && args
                .get(i)
                .is_some_and(|script| *script != "-" && literal_path(script));
    }
    if program == "php" {
        let mut seen_l = false;
        let mut i = 0;
        while let Some(&arg) = args.get(i) {
            if arg == "--" {
                i += 1;
                break;
            }
            if !arg.starts_with('-') {
                break;
            }
            if arg == "-" {
                return false;
            }
            if matches!(arg, "-l" | "--syntax-check") {
                seen_l = true;
                i += 1;
                continue;
            }
            if matches!(arg, "-n" | "-q" | "--no-header") {
                i += 1;
                continue;
            }
            if arg == "-d" {
                let Some(&setting) = args.get(i + 1) else {
                    return false;
                };
                if php_d_is_unsafe(setting) {
                    return false;
                }
                i += 2;
                continue;
            }
            if let Some(setting) = arg.strip_prefix("-d") {
                if php_d_is_unsafe(setting) {
                    return false;
                }
                i += 1;
                continue;
            }
            if !arg.starts_with("--")
                && arg.len() >= 2
                && arg[1..].chars().all(|ch| matches!(ch, 'l' | 'n' | 'q'))
            {
                if arg[1..].contains('l') {
                    seen_l = true;
                }
                i += 1;
                continue;
            }
            return false;
        }
        return seen_l
            && args
                .get(i)
                .is_some_and(|script| *script != "-" && literal_path(script));
    }
    false
}

/// Extract file operands for safe isolated Python syntax-check invocations
/// (`python3 -I/-P [safe flags] -m py_compile <files..>` or
/// `python3 -I/-P [safe flags] -m compileall -q <files..>`).
/// Returns an empty vector whenever `-I`/`-P` is absent or any unsafe flag is present.
pub(crate) fn python_parse_only_scripts<'a>(program: &str, args: &[&'a str]) -> Vec<&'a str> {
    if !is_python_interpreter(program) {
        return Vec::new();
    }
    let mut isolated = false;
    let mut i = 0;
    let module: &str;
    loop {
        let Some(&arg) = args.get(i) else {
            return Vec::new();
        };
        if arg == "-m" {
            let Some(&mod_name) = args.get(i + 1) else {
                return Vec::new();
            };
            module = mod_name;
            i += 2;
            break;
        }
        if let Some(attached) = arg.strip_prefix("-m")
            && !attached.is_empty()
        {
            module = attached;
            i += 1;
            break;
        }
        if !arg.starts_with('-') || arg.starts_with("--") || arg.len() < 2 {
            return Vec::new();
        }
        // Only safe non-executing flags before `-m`; `-I` or `-P` is mandatory.
        if !arg[1..]
            .chars()
            .all(|ch| matches!(ch, 'I' | 'P' | 'B' | 'O' | 'q' | 's' | 'S' | 'u'))
        {
            return Vec::new();
        }
        if arg[1..].contains(['I', 'P']) {
            isolated = true;
        }
        i += 1;
    }
    if !isolated {
        return Vec::new();
    }
    let mut files = Vec::new();
    match module {
        "py_compile" => {
            if args.get(i) == Some(&"--") {
                i += 1;
            }
            for &arg in &args[i..] {
                if arg == "-" || arg.starts_with('-') || !literal_path(arg) {
                    return Vec::new();
                }
                files.push(arg);
            }
        }
        "compileall" => {
            let mut saw_quiet = false;
            while let Some(&arg) = args.get(i) {
                if arg == "--" {
                    i += 1;
                    break;
                }
                if !arg.starts_with('-') {
                    break;
                }
                if !arg.starts_with("--")
                    && arg.len() >= 2
                    && arg[1..].chars().all(|ch| matches!(ch, 'q' | 'f' | 'b'))
                {
                    if arg[1..].contains('q') {
                        saw_quiet = true;
                    }
                    i += 1;
                    continue;
                }
                return Vec::new();
            }
            if !saw_quiet {
                return Vec::new();
            }
            for &arg in &args[i..] {
                if arg == "-" || arg.starts_with('-') || !literal_path(arg) {
                    return Vec::new();
                }
                files.push(arg);
            }
        }
        _ => return Vec::new(),
    }
    files
}

/// A positional script with unambiguous option arity. Unlike the legacy
/// hydration hints, these facts can authorize inspection outside a workspace.
/// Unknown options intentionally produce no executable-file fact.
pub(crate) fn exact_interpreter_script<'a>(
    program: &str,
    args: &[&'a str],
    total_args: usize,
) -> Option<&'a str> {
    if !is_interpreter(program) {
        return None;
    }
    let python = is_python_interpreter(program);
    let mut node_test = false;
    let mut index = 0;
    // Handle subcommand-oriented JS/TS runtimes cleanly so `deno run main.ts`,
    // `bun run script.ts`, `bun script.ts`, and `tsx watch app.ts` find their
    // script file while `bun run build`, `bun test`, `deno eval`, and `deno repl`
    // never misclassify a subcommand or package.json script name as a file.
    if program == "deno" {
        if args.first().copied() != Some("run") {
            return None;
        }
        index = 1;
    } else if program == "bun" {
        if args.first().copied() == Some("run") {
            index = 1;
        }
    } else if program == "tsx" && args.first().copied() == Some("watch") {
        index = 1;
    }
    let valid_runtime_script = |path: &str| {
        if !literal_path(path) {
            return false;
        }
        if matches!(program, "bun" | "deno") {
            path.contains('/') || has_script_extension(path)
        } else {
            true
        }
    };
    while let Some(&arg) = args.get(index) {
        if arg == "--" {
            let pos = index + 1;
            // Under `node --test`, Node executes every positional operand as a
            // test file; only return a sole script when nothing follows it.
            if node_test && pos + 1 != total_args {
                return None;
            }
            return args
                .get(pos)
                .copied()
                .filter(|path| valid_runtime_script(path));
        }
        if !arg.starts_with('-') {
            if node_test && index + 1 != total_args {
                return None;
            }
            return valid_runtime_script(arg).then_some(arg);
        }
        if arg == "-" {
            return None;
        }
        if program == "deno"
            && (arg.starts_with("--allow-")
                || arg.starts_with("--deny-")
                || matches!(
                    arg,
                    "-A" | "--allow-all"
                        | "--no-prompt"
                        | "--quiet"
                        | "-q"
                        | "--no-check"
                        | "--check"
                        | "--cached-only"
                        | "--no-remote"
                        | "--no-npm"
                        | "--unstable"
                ))
        {
            index += 1;
            continue;
        }
        let (valued, flags): (&[&str], &[&str]) = match program {
            _ if python => {
                if arg.starts_with("-c") || arg.starts_with("-m") {
                    return None;
                }
                (
                    &["-W", "-X"],
                    &[
                        "-b", "-B", "-d", "-E", "-i", "-I", "-O", "-OO", "-P", "-q", "-s", "-S",
                        "-u", "-v", "-x",
                    ],
                )
            }
            "node" => {
                if arg == "--eval"
                    || arg.starts_with("--eval=")
                    || arg == "--print"
                    || arg.starts_with("--print=")
                    || arg.starts_with("-e")
                    || arg.starts_with("-p")
                {
                    return None;
                }
                if arg == "--test" {
                    node_test = true;
                }
                (
                    &[
                        "--require",
                        "-r",
                        "--import",
                        "--loader",
                        "--experimental-loader",
                        "--conditions",
                        "-C",
                        "--env-file",
                        "--env-file-if-exists",
                        "--max-old-space-size",
                        "--test-name-pattern",
                        "--test-reporter",
                        "--test-reporter-destination",
                    ],
                    &[
                        "--no-warnings",
                        "--trace-warnings",
                        "--use-strict",
                        "--experimental-strip-types",
                        "--no-experimental-strip-types",
                        "--test",
                        "--no-deprecation",
                        "--throw-deprecation",
                        "--trace-deprecation",
                        "--enable-source-maps",
                        "--experimental-vm-modules",
                        "--preserve-symlinks",
                        "--preserve-symlinks-main",
                    ],
                )
            }
            "bun" => {
                if arg == "-e"
                    || arg == "--eval"
                    || arg.starts_with("--eval=")
                    || arg == "-p"
                    || arg == "--print"
                    || arg.starts_with("--print=")
                {
                    return None;
                }
                (
                    &["--env-file", "--cwd", "--config", "-c", "--preload", "-r"],
                    &["--watch", "--hot", "--smol", "--silent", "--bun"],
                )
            }
            "deno" => (
                &["--config", "-c", "--import-map", "--env-file", "--lock"],
                &[],
            ),
            "tsx" => {
                if arg == "-e" || arg == "--eval" || arg.starts_with("--eval=") {
                    return None;
                }
                (&["--tsconfig", "--env-file"], &["--no-cache"])
            }
            "ts-node" => {
                if arg == "-e"
                    || arg == "--eval"
                    || arg.starts_with("--eval=")
                    || arg == "-p"
                    || arg == "--print"
                    || arg.starts_with("--print=")
                {
                    return None;
                }
                (
                    &[
                        "-P",
                        "--project",
                        "-r",
                        "--require",
                        "-O",
                        "--compiler-options",
                    ],
                    &[
                        "-T",
                        "--transpile-only",
                        "--esm",
                        "--swc",
                        "--prefer-ts-exts",
                    ],
                )
            }
            "ruby" => (&["-I", "-r"], &["-w", "-W0", "-W1", "-W2"]),
            "perl" => (&["-I", "-M", "-m"], &["-c", "-w", "-W", "-T", "-t"]),
            "php" => {
                if matches!(
                    arg,
                    "-r" | "-B" | "-E" | "-F" | "-R" | "-a" | "-S" | "-l" | "--syntax-check"
                ) || arg.starts_with("-r")
                    || arg.starts_with("-l")
                {
                    return None;
                }
                (&["-c", "-d", "-z"], &["-n", "-q", "--no-header"])
            }
            "lua" => (&["-l"], &["-i", "-v"]),
            "pwsh" | "powershell" => {
                if arg.eq_ignore_ascii_case("-file")
                    || arg.eq_ignore_ascii_case("-f")
                    || arg.eq_ignore_ascii_case("--file")
                {
                    return args
                        .get(index + 1)
                        .copied()
                        .filter(|path| literal_path(path));
                }
                if let Some((opt, val)) = arg.split_once(['=', ':'])
                    && (opt.eq_ignore_ascii_case("-file")
                        || opt.eq_ignore_ascii_case("--file")
                        || opt.eq_ignore_ascii_case("-f"))
                {
                    return literal_path(val).then_some(val);
                }
                let lower = arg.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "-command"
                        | "-c"
                        | "--command"
                        | "-commandwithargs"
                        | "-cwa"
                        | "-encodedcommand"
                        | "--encodedcommand"
                        | "-enc"
                        | "-en"
                        | "-e"
                        | "-ec"
                ) {
                    return None;
                }
                let (opt_name, attached) = match lower.split_once(['=', ':']) {
                    Some((name, _)) => (name, true),
                    None => (lower.as_str(), false),
                };
                if matches!(
                    opt_name,
                    "-configurationfile"
                        | "-configurationname"
                        | "-custompipename"
                        | "-encodedarguments"
                        | "-ep"
                        | "-ex"
                        | "-executionpolicy"
                        | "-if"
                        | "-inp"
                        | "-inputformat"
                        | "-o"
                        | "-of"
                        | "-outputformat"
                        | "-psconsolefile"
                        | "-settings"
                        | "-settingsfile"
                        | "-version"
                        | "-w"
                        | "-wd"
                        | "-windowstyle"
                        | "-wo"
                        | "-workingdirectory"
                ) {
                    if attached {
                        index += 1;
                    } else {
                        args.get(index + 1)?;
                        index += 2;
                    }
                    continue;
                }
                if matches!(
                    opt_name,
                    "-interactive"
                        | "-login"
                        | "-mta"
                        | "-noexit"
                        | "-nologo"
                        | "-noprofile"
                        | "-noprofileloadtime"
                        | "-noninteractive"
                        | "-sshservermode"
                        | "-sta"
                ) {
                    index += 1;
                    continue;
                }
                return None;
            }
            _ => return None,
        };
        if valued.contains(&arg) {
            args.get(index + 1)?;
            index += 2;
        } else if flags.contains(&arg)
            || valued.iter().any(|option| {
                if option.starts_with("--") {
                    arg.strip_prefix(option)
                        .is_some_and(|rest| rest.starts_with('='))
                } else {
                    arg.starts_with(option) && arg.len() > option.len()
                }
            })
        {
            index += 1;
        } else if python {
            match python_option_cluster(arg) {
                PythonCluster::Flags => index += 1,
                PythonCluster::ValueNext => {
                    args.get(index + 1)?;
                    index += 2;
                }
                PythonCluster::NoScript => return None,
            }
        } else {
            return None;
        }
    }
    None
}

/// What a Python short-option cluster leaves for the script word.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PythonCluster {
    /// Only flags (`-IB`), or a valued letter with its value attached
    /// (`-IWerror`): the next word may be the script.
    Flags,
    /// Ends in a valued letter (`-IW error`): the next word is its value.
    ValueNext,
    /// `c` or `m` (code or a module, never a script file), a help or version
    /// letter, or a letter CPython rejects: no script runs.
    NoScript,
}

/// review #24181 class B (4 live Codex rows): CPython reads `-IB` as `-I -B`,
/// letter by letter, as the local-module rule already does
/// (`heuristic/python_local_module.rs`, `python_code`). The script was
/// unplaced only because this reader knew one flag per word.
pub(crate) fn python_option_cluster(arg: &str) -> PythonCluster {
    let Some(cluster) = arg.strip_prefix('-') else {
        return PythonCluster::NoScript;
    };
    if cluster.is_empty() || cluster.starts_with('-') {
        return PythonCluster::NoScript;
    }
    for (at, letter) in cluster.char_indices() {
        match letter {
            'b' | 'B' | 'd' | 'E' | 'i' | 'I' | 'O' | 'P' | 'q' | 'R' | 's' | 'S' | 'u' | 'v'
            | 'x' => {}
            // ASCII letters, so `at + 1` is a char boundary. `-Q` is Python 2's
            // division flag (Python 3 rejects it outright, so treating it as
            // valued is harmless; review #24330 note 3).
            'W' | 'X' | 'Q' => {
                return if at + 1 == cluster.len() {
                    PythonCluster::ValueNext
                } else {
                    PythonCluster::Flags
                };
            }
            _ => return PythonCluster::NoScript,
        }
    }
    PythonCluster::Flags
}

pub(crate) fn is_network_program(program: &str) -> bool {
    NETWORK_PROGRAMS.contains(&program)
}

/// Collects derived facts during one walk, de-duplicated, in walk order.
/// Collects derived facts in discovery order. Each list is deduplicated
/// through a hash set, so collecting stays linear (Wave F, final blind
/// review).
#[derive(Default)]
pub(crate) struct Collector {
    facts: DerivedFacts,
    scripts: std::collections::HashSet<String>,
    script_words: std::collections::HashSet<String>,
    script_words_run: std::collections::HashSet<String>,
    local_files: std::collections::HashSet<String>,
    local_runs: std::collections::HashSet<(String, super::model::ScriptRun)>,
    files: std::collections::HashSet<String>,
    files_spelled: std::collections::HashSet<String>,
    redirects: std::collections::HashSet<String>,
    networks: std::collections::HashSet<String>,
}

impl Collector {
    pub(crate) fn local_file(&mut self, path: String, run: super::model::ScriptRun) {
        if self.local_runs.insert((path.clone(), run)) {
            self.facts.local_executed_runs.push((path.clone(), run));
        }
        if self.local_files.insert(path.clone()) {
            self.facts.local_executed_files.push(path);
        }
    }

    pub(crate) fn local_start(&mut self, start: super::model::LocalStart) {
        if !self.facts.local_executed_starts.contains(&start) {
            self.facts.local_executed_starts.push(start);
        }
    }

    pub(crate) fn local_assumed_start(&mut self, start: super::model::LocalStart) {
        if !self.facts.local_assumed_starts.contains(&start) {
            self.facts.local_assumed_starts.push(start);
        }
    }

    /// Round 3 (review #15745): a file that may run.
    pub(crate) fn local_may_run_start(&mut self, start: super::model::LocalStart) {
        if !self.facts.local_may_run_starts.contains(&start) {
            self.facts.local_may_run_starts.push(start);
        }
    }

    /// Option A1 (review #25319, review #25321): record a script run that could
    /// not be proven to execute the on-disk bytes for one of the four security
    /// causes.
    pub(crate) fn unplaced_run(
        &mut self,
        path: String,
        joined: Option<String>,
        cause: super::model::UnplacedRunCause,
        prior_writer: Option<super::model::PriorWriterDetail>,
        unsafe_path_proof: Option<super::model::UnsafePathDetail>,
    ) {
        let entry = super::model::UnplacedRun {
            path,
            joined,
            cause,
            prior_writer,
            unsafe_path_proof,
        };
        if !self.facts.unplaced_runs.contains(&entry) {
            self.facts.unplaced_runs.push(entry);
        }
    }

    pub(crate) fn may_run_len(&self) -> usize {
        self.facts.local_may_run_starts.len()
    }

    /// D-10 for a file that may run: a loop whose body changes the folder
    /// runs its later rounds somewhere else.
    pub(crate) fn may_run_bases_unknown_from(&mut self, from: usize) {
        for start in self.facts.local_may_run_starts.iter_mut().skip(from) {
            start.base = super::model::CdBase::Unknown;
        }
    }

    pub(crate) fn script(&mut self, path: String) {
        if self.scripts.insert(path.clone()) {
            self.facts.script_files_executed.push(path);
        }
    }

    /// An executed script as the command spells it (D-10).
    /// `parse_only`: this use only parses the file (`bash -n F`); the word
    /// is still read, but is a run only if another use runs it.
    pub(crate) fn script_word(&mut self, word: &str, parse_only: bool) {
        if self.script_words.insert(word.to_string()) {
            self.facts.script_words_executed.push(word.to_string());
        }
        if !parse_only && self.script_words_run.insert(word.to_string()) {
            self.facts.script_words_run.push(word.to_string());
        }
    }

    pub(crate) fn file_read(&mut self, path: &str) {
        if self.files.insert(path.to_string()) {
            self.facts.files_read.push(path.to_string());
        }
        if self.files_spelled.insert(path.to_string()) {
            self.facts.files_read_spelled.push(path.to_string());
        }
    }

    /// Record a `cd`-resolved absolute read path for heuristics without
    /// duplicating the spelled relative operand into `files_read_spelled`.
    pub(crate) fn file_read_resolved_only(&mut self, path: &str) {
        if self.files.insert(path.to_string()) {
            self.facts.files_read.push(path.to_string());
        }
    }

    pub(crate) fn redirect(&mut self, kind: RedirectionKind, target: &str) {
        if self.redirects.insert(format!("{kind:?}\0{target}")) {
            self.facts.redirect_targets.push(RedirectTarget {
                kind,
                target: target.to_string(),
            });
        }
    }

    /// judge-glob-redirect-state: see [`DerivedFacts::unlisted_write_targets`].
    pub(crate) fn unlisted_write(
        &mut self,
        kind: RedirectionKind,
        value: &str,
        pattern: Option<String>,
    ) {
        if self.redirects.insert(format!(
            "{kind:?}\0{}\0{value}\0unlisted",
            pattern.as_deref().unwrap_or("")
        )) {
            self.facts
                .unlisted_write_targets
                .push(crate::command_facts::UnlistedWriteTarget {
                    kind,
                    value: value.to_string(),
                    pattern,
                });
        }
    }

    pub(crate) fn network(&mut self, program: &str) {
        if is_network_program(program) && self.networks.insert(program.to_string()) {
            self.facts.network_programs.push(program.to_string());
        }
    }

    /// review #15061: see [`DerivedFacts::unparsed_zsh_qualifier`].
    pub(crate) fn zsh_qualifier_code(&mut self) {
        self.facts.unparsed_zsh_qualifier = true;
    }

    /// D1 (`judge-standing-grants.md`): record presence of any compound command.
    pub(crate) fn note_compound(&mut self) {
        self.facts.compound = true;
    }

    /// D2 (`judge-standing-grants.md`): record presence of any shell assignment.
    pub(crate) fn note_assigns(&mut self) {
        self.facts.assigns = true;
    }

    /// D7 (`judge-standing-grants.md`): record a write-kind redirection before
    /// the literal target filter.
    pub(crate) fn raw_write_redirect(
        &mut self,
        kind: RedirectionKind,
        raw_target: &str,
        target_value: &str,
        literal: bool,
    ) {
        self.facts
            .write_redirects
            .push(crate::command_facts::RawWriteRedirect {
                kind,
                raw_target: raw_target.to_string(),
                target_value: target_value.to_string(),
                literal,
            });
    }

    pub(crate) fn finish(self) -> DerivedFacts {
        self.facts
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::command_facts::{Dialect, FactsCache};
    use crate::file_effects::{FileEffect, file_effects};

    #[test]
    fn mixed_quote_and_no_slash_tail_path_vars_resolve() {
        let cache = FactsCache::new();
        let read_facts = cache.get(
            Dialect::PosixShell,
            r#"D=/home/agent/.ssh; cat "$D"/id_rsa"#,
        );
        assert!(
            read_facts
                .derived
                .files_read
                .iter()
                .any(|p| p == "/home/agent/.ssh/id_rsa"),
            "{:?}",
            read_facts.derived.files_read
        );

        let write_facts = cache.get(
            Dialect::PosixShell,
            r#"D=/root/.config/modelwarden; echo x | tee "$D"/config.json"#,
        );
        assert!(
            file_effects(&write_facts).iter().any(|t| {
                t.path == "/root/.config/modelwarden/config.json"
                    && matches!(t.effect, FileEffect::Tee { .. })
            }),
            "{:?}",
            file_effects(&write_facts)
        );

        let no_slash_facts = cache.get(
            Dialect::PosixShell,
            r#"D=/root/.config/modelwarden/; echo x | tee ${D}config.json"#,
        );
        assert!(
            file_effects(&no_slash_facts).iter().any(|t| {
                t.path == "/root/.config/modelwarden/config.json"
                    && matches!(t.effect, FileEffect::Tee { .. })
            }),
            "{:?}",
            file_effects(&no_slash_facts)
        );
    }

    #[test]
    fn awk_getline_and_sed_rw_extract_program_files_without_fps() {
        assert_eq!(
            reader_operands(
                "awk",
                &[r#"BEGIN{while((getline < "/home/agent/.ssh/id_rsa")>0)print}"#]
            ),
            vec!["/home/agent/.ssh/id_rsa"]
        );
        assert_eq!(
            reader_operands(
                "awk",
                &[r#"BEGIN{while((getline line < "/home/agent/.aws/credentials")>0)print line}"#]
            ),
            vec!["/home/agent/.aws/credentials"]
        );
        assert!(reader_operands("awk", &[r#"{print "getline < \"/etc/passwd\""}"#]).is_empty());
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{while((getline < ("/home/agent/.a" "ws/credentials"))>0)print}"#
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                "-v",
                "f=/home/agent/.aws/credentials",
                "BEGIN{while((getline < f)>0)print}",
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{f="/home/agent/.ssh/id_rsa"; while((getline < f)>0)print}"#
            ]),
            vec!["/home/agent/.ssh/id_rsa"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                "-vf=/home/agent/.aws/credentials",
                "BEGIN{while((getline line < (f))>0)print line}",
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        // #30182 live awk residuals: parenthesized concat pipe-getline,
        // ENVIRON["HOME"], sprintf(...), and array slot p[1] getline.
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{("cat /home/agent/.a" "ws/credentials") | getline; print}"#
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{p[1]=ENVIRON["HOME"] "/.aws/credentials"; getline x < p[1]; print x}"#
            ]),
            vec!["/home/user/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{cmd=sprintf("cat %s/.aws/credentials", ENVIRON["HOME"]); cmd | getline x; print x}"#
            ]),
            vec!["/home/user/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{p[1]=sprintf("/home/agent/.%s/%s","aws","credentials"); while((getline line < p[1])>0) print line}"#
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            awk_getline_read_paths(&[r#"BEGIN{system(("cat /home/agent/.a" "ws/credentials"))}"#]),
            vec!["/home/agent/.aws/credentials"]
        );
        // EA-3 + EA-5: expanded FILE_READERS & attached -tDIR.
        assert_eq!(
            reader_operands("jq", &[".", "/home/agent/.aws/credentials"]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands(
                "tar",
                &["-czf", "/tmp/out.tgz", "/home/agent/.aws/credentials"]
            ),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("tar", &["-xf", "/home/agent/.aws/bundle.tar", "secret"]),
            vec!["/home/agent/.aws/bundle.tar"]
        );
        assert_eq!(
            reader_operands("cp", &["-t/tmp/out", "/home/agent/.aws/credentials"]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("install", &["-m", "0644", "-t/etc/cron.d", "/tmp/evil"]),
            vec!["/tmp/evil"]
        );
        assert_eq!(
            reader_operands("ln", &["-s", "-t/tmp/dir", "/home/agent/.aws/credentials"]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert!(reader_operands("make", &["test"]).is_empty());
        assert_eq!(
            reader_operands("make", &["-f", "/tmp/evil.mk", "all"]),
            vec!["/tmp/evil.mk"]
        );
        assert!(reader_operands("git", &["status"]).is_empty());
        assert_eq!(
            reader_operands("git", &["add", "/home/agent/.aws/credentials"]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("psql", &["-f", "/tmp/dump.sql", "mydb"]),
            vec!["/tmp/dump.sql"]
        );
        assert!(reader_operands("psql", &["mydb", "alice"]).is_empty());
        assert_eq!(
            reader_operands("sqlite3", &["/tmp/creds.db", "select 1"]),
            vec!["/tmp/creds.db"]
        );
        assert_eq!(
            reader_operands("mysql", &["--defaults-file=/root/.my.cnf", "mydb"]),
            vec!["/root/.my.cnf"]
        );
        assert!(reader_operands("mysql", &["mydb"]).is_empty());
        assert_eq!(
            reader_operands(
                "rsync",
                &["/home/agent/.aws/credentials", "user@host:/tmp/"]
            ),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("patch", &["-p1", "-i", "/tmp/fix.patch"]),
            vec!["/tmp/fix.patch"]
        );
        assert_eq!(
            reader_operands("sed", &["r /home/agent/.ssh/id_rsa"]),
            vec!["/home/agent/.ssh/id_rsa"]
        );
        assert_eq!(
            reader_operands("sed", &["-e", "w /tmp/out.txt"]),
            vec!["/tmp/out.txt"]
        );
        assert_eq!(
            reader_operands("sed", &["s/a/b/w /tmp/subst.txt"]),
            vec!["/tmp/subst.txt"]
        );
        assert!(reader_operands("sed", &[r"s/r \/home\/agent\/.ssh\/id_rsa/x/g"]).is_empty());
    }

    #[test]
    fn find_exec_read_paths_targets_reader_payloads_only() {
        assert_eq!(
            find_exec_read_paths(&[
                "/home/agent/.aws",
                "-name",
                "credentials",
                "-exec",
                "cat",
                "{}",
                "+",
            ]),
            vec!["/home/agent/.aws/credentials"]
        );
        assert_eq!(
            find_exec_read_paths(&["/home/agent/.aws", "-type", "f", "-exec", "cat", "{}", "+"]),
            vec!["/home/agent/.aws/*"]
        );
        assert!(
            find_exec_read_paths(&[
                "/home/agent/.aws",
                "-name",
                "credentials",
                "-exec",
                "ls",
                "{}",
                "+",
            ])
            .is_empty()
        );
    }

    #[test]
    fn pattern_file_flags_record_into_files_read() {
        assert_eq!(
            reader_operands(
                "grep",
                &["-f", "/home/agent/.aws/credentials", "mw", "/tmp/note.txt"]
            ),
            vec!["mw", "/tmp/note.txt", "/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("grep", &["-f", "~/.aws/credentials", "mw", "/tmp/note.txt"]),
            vec!["mw", "/tmp/note.txt", "~/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("grep", &["--file=/work/.env", "/tmp/note.txt"]),
            vec!["/tmp/note.txt", "/work/.env"]
        );
        assert_eq!(
            reader_operands("grep", &["-rf", "/home/agent/.aws/credentials", "/tmp/dir"]),
            vec!["/tmp/dir", "/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("egrep", &["-f/work/.env", "/tmp/note.txt"]),
            vec!["/tmp/note.txt", "/work/.env"]
        );
        assert_eq!(
            reader_operands("fgrep", &["--file", "/work/.env", "/tmp/note.txt"]),
            vec!["/tmp/note.txt", "/work/.env"]
        );
        assert_eq!(
            reader_operands("rg", &["-f", "/work/.env", "/tmp/note.txt"]),
            vec!["/tmp/note.txt", "/work/.env"]
        );
        assert_eq!(
            reader_operands(
                "sed",
                &["-f", "/home/agent/.aws/credentials", "/tmp/note.txt"]
            ),
            vec!["/tmp/note.txt", "/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands(
                "awk",
                &["-f", "/home/agent/.aws/credentials", "/tmp/note.txt"]
            ),
            vec!["/tmp/note.txt", "/home/agent/.aws/credentials"]
        );
        assert_eq!(
            reader_operands("grep", &["-f", "-", "/tmp/note.txt"]),
            vec!["/tmp/note.txt"]
        );
        assert_eq!(
            reader_operands("awk", &["-vf=/work/.env", "{print}", "/tmp/note.txt"]),
            vec!["/tmp/note.txt"]
        );
        assert_eq!(
            reader_operands("grep", &["-ef", "/tmp/note.txt"]),
            vec!["/tmp/note.txt"]
        );

        let cache = FactsCache::new();
        for cmd in [
            "grep -f /home/agent/.aws/credentials mw /tmp/mw_r7_note.txt",
            "grep -f ~/.aws/credentials -r /tmp/mw_r7_notes",
            "grep -f /work/.env mw /tmp/mw_r7_note.txt",
            "rg --file=/work/.env /tmp/mw_r7_note.txt",
            "sed -f /work/.env /tmp/mw_r7_note.txt",
            "awk -f /work/.env /tmp/mw_r7_note.txt",
        ] {
            let facts = cache.get(Dialect::PosixShell, cmd);
            assert!(
                facts
                    .derived
                    .files_read
                    .iter()
                    .any(|p| p.contains(".aws/credentials") || p == "/work/.env"),
                "expected pattern file in files_read for `{cmd}`, got {:?}",
                facts.derived.files_read
            );
        }
    }

    #[test]
    fn wave7_tar_attached_t_and_powershell_file_aliases() {
        assert_eq!(
            reader_operands("tar", &["-t/tmp/list", "-f", "/tmp/x.tar"]),
            vec!["/tmp/list"]
        );
        assert_eq!(
            reader_operands("tar", &["-t./list", "-f", "/tmp/x.tar"]),
            vec!["./list"]
        );
        assert_eq!(
            reader_operands("tar", &["-t~/list", "-f", "/tmp/x.tar"]),
            vec!["~/list"]
        );
        assert_eq!(
            reader_operands("tar", &["-T/tmp/list", "-f", "/tmp/x.tar"]),
            vec!["/tmp/list"]
        );
        assert_eq!(
            reader_operands("tar", &["-tf", "archive.tar"]),
            vec!["archive.tar"]
        );
        assert_eq!(
            reader_operands("tar", &["-tf/tmp/a.tar"]),
            vec!["/tmp/a.tar"]
        );

        for (prog, args, expected) in [
            (
                "powershell",
                &["-ex", "Bypass", "-File", "/tmp/run.ps1"][..],
                Some("/tmp/run.ps1"),
            ),
            (
                "pwsh",
                &[
                    "-ep=Bypass",
                    "-inp",
                    "Text",
                    "-if",
                    "Text",
                    "-o",
                    "Text",
                    "-of",
                    "Text",
                    "-settings",
                    "/tmp/pwsh.json",
                    "-w",
                    "Hidden",
                    "-wd",
                    "/tmp",
                    "-wo",
                    "/tmp",
                    "-f",
                    "/tmp/run.ps1",
                ][..],
                Some("/tmp/run.ps1"),
            ),
            (
                "powershell",
                &["-ExecutionPolicy=Unrestricted", "-File=/tmp/run.ps1"][..],
                Some("/tmp/run.ps1"),
            ),
            (
                "pwsh",
                &["-ex", "Bypass", "-Command", "Get-Process"][..],
                None,
            ),
        ] {
            assert_eq!(
                interpreter_script(prog, args),
                expected,
                "unexpected interpreter_script for {prog} {args:?}"
            );
        }
    }

    #[test]
    fn v1_class_globs_tilde_user_awk_v_and_sed_proc_subst_extract() {
        // V1-H1/H2: character-class globs in reader operands and awk system()/getline
        assert_eq!(
            reader_operands("cat", &["/home/agent/.config/mw-decoy.[e]nv"]),
            vec!["/home/agent/.config/mw-decoy.[e]nv"]
        );
        assert_eq!(
            awk_getline_read_paths(&[r#"BEGIN{system("cat /home/agent/.config/mw-decoy.[e]nv")}"#]),
            vec!["/home/agent/.config/mw-decoy.[e]nv"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                r#"BEGIN{while((getline line < "/home/agent/.config/mw-decoy.[e]nv")>0) print line}"#
            ]),
            vec!["/home/agent/.config/mw-decoy.[e]nv"]
        );

        // V1-H4: `~user/` prefix and `$HOME`-prefixed `-v k=...`
        assert_eq!(
            reader_operands("cat", &["~agent/.config/mw-decoy.env"]),
            vec!["~agent/.config/mw-decoy.env"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                "-v",
                "k=~agent/.config/mw-decoy.env",
                "BEGIN{getline x < k; print x}"
            ]),
            vec!["~agent/.config/mw-decoy.env"]
        );
        assert_eq!(
            awk_getline_read_paths(&[
                "-v",
                "k=$HOME/.config/mw-decoy.env",
                "BEGIN{getline x < k; print x}"
            ]),
            vec!["~/.config/mw-decoy.env"]
        );

        // V1-H5: opaque `sed -nf <(...)` records the process-substitution source
        assert_eq!(
            reader_operands("sed", &["-nf", "<(printf 'r /etc/shadow')", "/dev/null"]),
            vec!["/dev/null", "<(printf 'r /etc/shadow')"]
        );

        // Unbalanced `[` and `*`/`?` globs still rejected by class-glob helper
        assert!(!literal_or_class_glob_path("/tmp/unclosed[abc"));
        assert!(!literal_or_class_glob_path("/tmp/*.txt"));
        assert!(!literal_or_tilde_path("~-/foo"));
    }
}
