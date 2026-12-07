//! `vibe_execution_surface` (DV1): Mistral Vibe's own execution tools in the
//! shapes a command rule cannot fully see. Judge tier: never a Block, never a
//! heuristic Allow.
//!
//! Vibe 3.0.4 exposes `run_typescript` (`code`) to the model and reaches its
//! `process_*` tools from inside that code through the `tools.*` bridge, where
//! each inner call fires its own `pre_tool` hook (Ledger #5008, from Vibe's own
//! models). `process_start`'s `command` and each line of `process_write`'s
//! `text` are shell text and go through every shell rule
//! (`command_facts::dialect`, `wrapper_tools`). This row adds what those rules
//! cannot see (review #4975, #5143, #5294; Coordinator #5299, #5303):
//!
//! - `run_typescript`: always. Only Vibe's `tools.*` calls are re-hooked; plain
//!   Deno/Node APIs (`Deno.Command`, `child_process`, `fetch`, `fs`) inside the
//!   code are not, so the judge reads the whole code. A cut rendering already
//!   cannot be allowed (`judged_arguments_were_cut`, any tool).
//! - `process_start`:
//!   - an `env` with any key outside a short benign list: a starting process can
//!     load or run code its `command` does not show (`BASH_ENV`, `LD_PRELOAD`,
//!     `NODE_OPTIONS`, `GIT_PAGER`, `HOME`, a `PATH` putting another directory
//!     first, …). Keys compare case-insensitively (`Path` is `PATH` on Windows);
//!   - a REPL start anywhere in the command: what it runs arrives later through
//!     `process_write`, which shell rules cannot read.
//! - `process_write` that is not plain complete shell lines: `control` keys or
//!   raw `bytesBase64` keystrokes; a fragment without a final line end (a
//!   command assembled across writes); any control character but the inner
//!   line ends (C0 with tab, which a PTY completes, DEL, C1, ESC); a carriage
//!   return inside the text (a PTY turns it into Enter; the shell rules also
//!   read each such line on its own, `wrapper_tools::extract_wrapped_command`);
//!   a REPL start; a line that reads as code rather than a command; a line the
//!   interactive shell rewrites after the rules read it (history expansion:
//!   `^old^new`, `!!:s/a/b/`, `!rm`; `fc`). A program word held in a variable
//!   (`$X …`) is already judged by `unresolved_dynamic_execution`.
//!
//! A REPL start is found in the command facts, never in the raw words: every
//! execution the text runs counts, behind launch wrappers (`env`, `exec`,
//! `nohup`, `timeout`, `stdbuf`, `nice`, `setsid`, `sudo`, …) and at the head of
//! every pipeline or list segment, while a quoted word stays data (`echo '|
//! python3'` starts nothing). It is an interpreter with no script or code
//! operand (`python3`, `python3 -i x.py`, `python3 -m asyncio`, `node -i`,
//! `deno repl`, `perl -de0`; a flag's value is not an operand: `python3 -W
//! ignore`, `node -r ./x.js`), a program that prompts whatever its operands
//! (`ghci`, `iex`; `gdb`, `lldb` and `erl` unless in batch; `lua`/`julia`/
//! `expect -i`, `perl -d`), a database client without a one-shot flag
//! (`psql`, `mysql`, `sqlite3`, `redis-cli`, `mongosh`: they run shell commands
//! themselves), or a shell whose lines are not POSIX (`cmd`, `pwsh`, `xonsh`,
//! `nu`).
//!
//! `process_output`, `process_list` and `process_stop` take Vibe's own process
//! handle, not an OS pid (Ledger #5008), and are left to the other rules.
//!
//! Residuals (gap table): no per-handle tracking, so after a REPL started
//! indirectly only lines that read as code are judged; shell state that
//! persists across writes (aliases, functions, `cd`) is not tracked;
//! `process_start`'s `cwd` is not shown to the shell rules; the process tools
//! are `PosixShell` on every platform (Vibe runs PowerShell text on Windows).

use std::iter::Peekable;
use std::str::Chars;

use crate::command_facts::{Dialect, FactsCache};
use crate::types::ToolCall;
use crate::wrapper_tools::wrapper_match_name;
use serde_json::Value;

/// Environment keys that only shape output or locale. Any other key sends the
/// start to the judge. Compared case-insensitively.
const BENIGN_ENV: &[&str] = &[
    "TERM",
    "LANG",
    "LANGUAGE",
    "TZ",
    "NO_COLOR",
    "FORCE_COLOR",
    "CLICOLOR",
    "CI",
    "COLUMNS",
    "LINES",
    "RUST_LOG",
    "RUST_BACKTRACE",
];

/// Interpreters whose start without a script or code operand is a REPL
/// reading code from later writes.
const INTERPRETERS: &[&str] = &[
    "python", "python2", "python3", "pypy", "pypy3", "py", "pythonw", "ipython", "node", "nodejs",
    "deno", "bun", "irb", "ruby", "perl", "php", "lua", "luajit", "r", "julia", "scala", "jshell",
    "tclsh", "wish", "expect",
];

/// The Python launchers (`py` is the Windows one), which share Python's flags.
const PYTHONS: &[&str] = &[
    "python", "python2", "python3", "pypy", "pypy3", "py", "pythonw",
];

/// REPLs whatever their operands: `ghci x.hs` loads the file and prompts,
/// `iex -S mix` runs the project and prompts.
const ALWAYS_INTERACTIVE: &[&str] = &["ghci", "iex"];

/// Programs that prompt (and run shell commands: gdb/lldb `shell …`, erl
/// `os:cmd`) even with a program operand, unless told to run in batch.
const PROMPT_UNLESS_BATCH: &[(&str, &[&str])] = &[
    (
        "gdb",
        &["-batch", "--batch", "-batch-silent", "--batch-silent"],
    ),
    ("lldb", &["-b", "--batch"]),
    ("erl", &["-noshell", "-noinput", "-detached"]),
];

/// Flags whose next word is their value, per program, so the value is never
/// read as a script or SQL operand (`python3 -W ignore`, `node -r ./x.js`,
/// `sqlite3 -cmd '.shell x' app.db` all still prompt).
const VALUED_FLAGS: &[(&[&str], &[&str])] = &[
    (PYTHONS, &["-W", "-X", "--check-hash-based-pycs"]),
    (
        &["node", "nodejs"],
        &[
            "-r",
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "-C",
            "--conditions",
            "--env-file",
            "--input-type",
            "--title",
        ],
    ),
    (&["irb", "ruby"], &["-r", "-I", "-E", "-C"]),
    (&["lua", "luajit"], &["-l"]),
    (
        &["julia"],
        &[
            "-L",
            "--load",
            "-J",
            "--sysimage",
            "-t",
            "--threads",
            "-p",
            "--procs",
        ],
    ),
    (
        &["sqlite3"],
        &[
            "-cmd",
            "-init",
            "-separator",
            "-newline",
            "-nullvalue",
            "-vfs",
            "-mmap",
            "-lookaside",
            "-heap",
            "-maxsize",
            "-escape",
        ],
    ),
    (
        &["redis-cli"],
        &[
            "-h", "-p", "-a", "-n", "-u", "-s", "-r", "-i", "-d", "--user", "--pass", "--sni",
            "--cacert", "--cert", "--key",
        ],
    ),
];

/// Database clients: a REPL unless a one-shot flag or operand is present, and
/// each runs shell commands itself (psql `\!`, mysql `system`, sqlite3
/// `.shell`).
const DATABASE_CLIENTS: &[&str] = &[
    "psql",
    "mysql",
    "mariadb",
    "sqlite3",
    "redis-cli",
    "mongosh",
    "mongo",
];

/// Shells whose lines are not POSIX shell text: a start without a one-shot
/// command is a REPL in another dialect.
const OTHER_SHELLS: &[&str] = &["cmd", "pwsh", "powershell", "xonsh", "nu"];

/// Python modules that are interactive consoles (`python3 -m code`).
const PYTHON_CONSOLES: &[&str] = &[
    "code", "asyncio", "idlelib", "pdb", "ipython", "ptpython", "bpython",
];

/// First words that start code in a REPL, not a shell command.
const CODE_KEYWORDS: &[&str] = &[
    "import", "from", "const", "let", "var", "await", "async", "def", "class", "lambda", "require",
];

/// Whether `tc` is one of Vibe's execution tools in a shape the shell rules
/// cannot fully judge.
pub(super) fn vibe_execution_surface(tc: &ToolCall) -> bool {
    let name = wrapper_match_name(&tc.provider, &tc.name);
    if name.eq_ignore_ascii_case("run_typescript") {
        return true;
    }
    if name.eq_ignore_ascii_case("process_start") {
        return env_is_not_benign(tc.arguments.get("env"))
            || tc
                .arguments
                .get("command")
                .and_then(Value::as_str)
                .is_some_and(starts_repl);
    }
    if name.eq_ignore_ascii_case("process_write") {
        return write_is_not_plain_shell_lines(&tc.arguments);
    }
    false
}

fn env_is_not_benign(env: Option<&Value>) -> bool {
    match env {
        None | Some(Value::Null) => false,
        Some(Value::Object(map)) => map.keys().any(|key| {
            let benign = BENIGN_ENV.iter().any(|ok| key.eq_ignore_ascii_case(ok))
                || key.len() > 3
                    && key
                        .get(..3)
                        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("LC_"));
            !benign
        }),
        // Not the shape Vibe's model accepts: let the judge read it.
        Some(_) => true,
    }
}

/// A program word without its path, case or version: `/usr/bin/python3` and
/// `python3.12` are `python3`; `PYTHON.EXE` and `C:\Py\Python3.12.EXE` are
/// `python` and `python3` (the case is folded before `.exe` is removed).
fn program_name(word: &str) -> String {
    let base = word
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(word)
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base).to_string();
    match base.split_once('.') {
        Some((stem, version)) if version.chars().all(|c| c.is_ascii_digit() || c == '.') => {
            stem.to_string()
        }
        _ => base,
    }
}

/// Whether the shell text starts a REPL anywhere: every execution the command
/// facts find, behind launch wrappers and at each segment head. Quoted words
/// are data and start nothing.
fn starts_repl(text: &str) -> bool {
    let facts = FactsCache::new().get(Dialect::PosixShell, text);
    facts.executions.iter().any(|execution| {
        execution.program.literal
            && is_repl_start(
                &program_name(&execution.program.normalized),
                &execution.argv,
            )
    })
}

/// Whether `program` with `argv` (the words after it) is a REPL start.
fn is_repl_start(program: &str, argv: &[String]) -> bool {
    let program = program.strip_suffix(".com").unwrap_or(program);
    if DATABASE_CLIENTS.contains(&program) {
        return !database_one_shot(program, argv);
    }
    if OTHER_SHELLS.contains(&program) {
        return other_shell_is_interactive(program, argv);
    }
    if ALWAYS_INTERACTIVE.contains(&program) {
        return true;
    }
    if let Some((_, batch)) = PROMPT_UNLESS_BATCH
        .iter()
        .find(|(name, _)| *name == program)
    {
        return !argv.iter().any(|arg| batch.contains(&arg.as_str()));
    }
    if !INTERPRETERS.contains(&program) {
        return false;
    }
    if PYTHONS.contains(&program) && python_is_interactive(argv) {
        return true;
    }
    if matches!(program, "node" | "nodejs")
        && argv.iter().any(|arg| arg == "-i" || arg == "--interactive")
    {
        return true;
    }
    if matches!(program, "deno" | "bun")
        && argv
            .iter()
            .find(|arg| !arg.starts_with('-'))
            .is_some_and(|sub| sub == "repl")
    {
        return true;
    }
    // Interactive after the script: `lua -i x.lua`, `julia -i x.jl`,
    // `expect -i`; perl's debugger (`perl -d -e 0`, `perl -de0`).
    if matches!(program, "lua" | "luajit" | "julia" | "expect")
        && argv.iter().any(|arg| arg == "-i")
    {
        return true;
    }
    if program == "perl" && argv.iter().any(|arg| perl_debugger(arg)) {
        return true;
    }
    // No script or code operand: every word is a flag or a flag's value (`-`
    // is stdin).
    operands(program, argv).is_empty()
}

/// The words after `program` that are operands: not a flag, and not the value
/// of a flag that takes one ([`VALUED_FLAGS`]).
fn operands<'a>(program: &str, argv: &'a [String]) -> Vec<&'a str> {
    let valued: Vec<&str> = VALUED_FLAGS
        .iter()
        .filter(|(programs, _)| programs.contains(&program))
        .flat_map(|(_, flags)| flags.iter().copied())
        .collect();
    let mut found = Vec::new();
    let mut words = argv.iter();
    while let Some(word) = words.next() {
        if valued.contains(&word.as_str()) {
            words.next();
        } else if !word.starts_with('-') {
            found.push(word.as_str());
        }
    }
    found
}

/// A perl short-flag cluster that starts the debugger: `-d`, `-de0`, `-wd`,
/// before any flag that takes the rest of the word. `-d:Module` runs a
/// `Devel::` module (a profiler), not the debugger.
///
/// `-l` and `-0` take only a number, not the rest of the word, so the cluster
/// continues after it: `perl -l0d -e 0` and `perl -0d -e 0` start the debugger
/// just as `perl -ld -e 0` does (review #5693).
fn perl_debugger(arg: &str) -> bool {
    let Some(flags) = arg.strip_prefix('-') else {
        return false;
    };
    if flags.starts_with('-') {
        return false;
    }
    let mut letters = flags.chars().peekable();
    while let Some(letter) = letters.next() {
        if "eEIMmxC".contains(letter) {
            return false;
        }
        // `-l` takes octal line-end digits (`-l0`): a separator for `-0`.
        if letter == 'l' {
            skip_octal(&mut letters);
            continue;
        }
        // `-0` takes an octal record separator, or `0x`/`0X` and hex digits:
        // in `-0xd` the `d` is the separator, not the debugger.
        if letter == '0' {
            let hex = matches!(letters.peek(), Some('x' | 'X'))
                && letters
                    .clone()
                    .nth(1)
                    .is_some_and(|c| c.is_ascii_hexdigit());
            if hex {
                letters.next();
                while letters
                    .peek()
                    .is_some_and(|digit| digit.is_ascii_hexdigit())
                {
                    letters.next();
                }
            } else {
                skip_octal(&mut letters);
            }
            continue;
        }
        if letter == 'd' {
            return letters.peek() != Some(&':');
        }
    }
    false
}

/// Consumes the octal digits of a `-l`/`-0` value, leaving the rest of the
/// cluster for the caller.
fn skip_octal(letters: &mut Peekable<Chars<'_>>) {
    while letters
        .peek()
        .is_some_and(|digit| matches!(digit, '0'..='7'))
    {
        letters.next();
    }
}

/// `python -i …`, a short-flag cluster with `i` before any flag that takes a
/// value (`-ic` yes, `-mpip` no), a console module (`-m asyncio`,
/// `-masyncio`), or code read from stdin (`/dev/stdin`).
fn python_is_interactive(argv: &[String]) -> bool {
    let cluster_with_i = |arg: &str| {
        arg.strip_prefix('-').is_some_and(|flags| {
            !flags.starts_with('-')
                && flags
                    .chars()
                    .take_while(|c| !"cmWXQ".contains(*c))
                    .any(|c| c == 'i')
        })
    };
    let console = |module: &str| PYTHON_CONSOLES.contains(&module.to_ascii_lowercase().as_str());
    argv.iter()
        .any(|arg| cluster_with_i(arg) || arg == "/dev/stdin")
        || argv
            .windows(2)
            .any(|pair| pair[0] == "-m" && console(&pair[1]))
        || argv.iter().any(|arg| {
            arg.strip_prefix("-m")
                .is_some_and(|m| !m.is_empty() && console(m))
        })
}

/// A database client given its work up front.
fn database_one_shot(program: &str, argv: &[String]) -> bool {
    let has = |flags: &[&str]| {
        argv.iter().any(|arg| {
            flags.iter().any(|flag| {
                arg == flag
                    || flag.starts_with("--") && arg.starts_with(&format!("{flag}="))
                    || !flag.starts_with("--") && arg.len() > 2 && arg.starts_with(flag)
            })
        })
    };
    match program {
        "psql" => has(&["-c", "--command", "-f", "--file"]),
        "mysql" | "mariadb" => has(&["-e", "--execute"]),
        "mongosh" | "mongo" => has(&["--eval", "-f", "--file"]),
        // sqlite3 DB SQL: the second operand is the statement (`-cmd` and
        // `-init` values are not operands, and still open the prompt).
        "sqlite3" => operands(program, argv).len() >= 2,
        // redis-cli [options] COMMAND: an operand that is not an option's value.
        "redis-cli" => !operands(program, argv).is_empty(),
        _ => false,
    }
}

/// `cmd` without `/c` (or with `/k`), PowerShell without `-Command`/`-File`
/// (or with `-NoExit`), `xonsh`/`nu` without `-c`.
fn other_shell_is_interactive(program: &str, argv: &[String]) -> bool {
    let lower: Vec<String> = argv.iter().map(|arg| arg.to_ascii_lowercase()).collect();
    let any = |flags: &[&str]| lower.iter().any(|arg| flags.contains(&arg.as_str()));
    match program {
        "cmd" => any(&["/k"]) || !any(&["/c", "/r"]),
        "pwsh" | "powershell" => {
            any(&["-noexit"])
                || !any(&[
                    "-c",
                    "-command",
                    "-f",
                    "-file",
                    "-encodedcommand",
                    "-e",
                    "-ec",
                ])
        }
        _ => !any(&["-c"]),
    }
}

/// A line whose words read as code for a REPL rather than as a shell command:
/// a first word holding `(`, `)`, `;` or `{`, a `.` outside a path, a
/// leading `\` (psql/mysql meta-commands such as `\!`), or a code keyword; or a
/// second word that is an assignment operator (`x = …`, `x += …`, `x := …`; a
/// shell assignment has no spaces).
fn line_reads_as_code(line: &str) -> bool {
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return false;
    };
    // `=` alone is not code in the first word: `FOO=1 make` is a shell
    // assignment; `x=__import__('os')` is caught by its `(`.
    if first.contains(['(', ')', ';', '{']) || first.starts_with('\\') {
        return true;
    }
    if CODE_KEYWORDS.contains(&first) {
        return true;
    }
    let is_path = first.starts_with("./")
        || first.starts_with("../")
        || first.starts_with('/')
        || first.starts_with("~/");
    if first.contains('.') && !is_path {
        return true;
    }
    words.next().is_some_and(|second| {
        second.starts_with('=')
            || second.starts_with("+=")
            || second.starts_with(":=")
            || second.starts_with("-=")
    })
}

/// A line the interactive shell rewrites after the rules read it (review #5404):
/// Vibe runs `process_start` as `[shell, "-c", command]` on a PTY, so a started
/// `bash` is interactive and expands history. `^old^new` and any `!` followed
/// by something other than whitespace, `=`, `(` or the line end (`!!`,
/// `!-1:s/a/b/`, `!rm`, also inside double quotes) re-run an earlier line
/// edited. `[ a != b ]`, `test ! -f x` and `ls !(*.rs)` never expand. Quote-blind
/// on purpose: `echo 'done!x'` costs one judge call.
fn line_expands_history(line: &str) -> bool {
    if line.trim_start().starts_with('^') {
        return true;
    }
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '!'
            && chars
                .peek()
                .is_some_and(|next| !(next.is_whitespace() || *next == '=' || *next == '('))
        {
            return true;
        }
    }
    false
}

/// Whether the lines run `fc`, which re-runs an earlier line edited
/// (`fc -s a=b`). zsh's `r` is the same tool (`fc -e -`), so `r a=b` re-runs
/// and edits the previous line too; `r` alone is R's littler, which is a REPL
/// start and is judged without this. A program word held in a variable
/// (`$X …`) is left to `unresolved_dynamic_execution`, which already judges
/// it.
fn runs_fc(body: &str) -> bool {
    let facts = FactsCache::new().get(Dialect::PosixShell, body);
    facts.executions.iter().any(|execution| {
        execution.program.literal
            && matches!(
                program_name(&execution.program.normalized).as_str(),
                "fc" | "r"
            )
    })
}

fn write_is_not_plain_shell_lines(arguments: &Value) -> bool {
    let present = |key: &str| arguments.get(key).is_some_and(|value| !value.is_null());
    if present("control") || present("bytesBase64") {
        return true;
    }
    let Some(text) = arguments.get("text").and_then(Value::as_str) else {
        // No text and no keys: nothing is written, or the shape is unknown.
        return present("text");
    };
    let Some(body) = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .or_else(|| text.strip_suffix('\r'))
    else {
        return true; // a fragment: no final line end
    };
    // `char::is_control` is Unicode Cc: C0, DEL and C1. Only inner LFs are
    // plain: a tab completes on a PTY, a CR inside the text is Enter.
    if body.chars().any(|ch| ch.is_control() && ch != '\n') {
        return true;
    }
    starts_repl(body)
        || runs_fc(body)
        || body
            .split('\n')
            .any(|line| line_reads_as_code(line) || line_expands_history(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(name: &str, arguments: Value) -> ToolCall {
        ToolCall {
            provider: "hook:vibe".into(),
            call_id: "c1".into(),
            name: name.into(),
            arguments,
            index: None,
        }
    }

    fn surface(name: &str, arguments: Value) -> bool {
        vibe_execution_surface(&call(name, arguments))
    }

    fn start(command: &str) -> bool {
        surface("process_start", json!({"command": command}))
    }

    fn write(text: &str) -> bool {
        surface("process_write", json!({"processId": "p1", "text": text}))
    }

    #[test]
    fn run_typescript_is_always_routed_to_the_judge() {
        assert!(surface(
            "run_typescript",
            json!({"code": "await new Deno.Command('echo', {args: ['mw-vibe-marker']}).output();"})
        ));
        assert!(surface("run_typescript", json!({"code": "1 + 1"})));
    }

    #[test]
    fn process_start_env_outside_the_benign_list_is_routed_to_the_judge() {
        for env in [
            json!({"BASH_ENV": "/var/tmp/x.sh"}),
            json!({"LD_PRELOAD": "/var/tmp/x.so"}),
            json!({"NODE_OPTIONS": "--require /var/tmp/x.js"}),
            json!({"PATH": "/var/tmp/bin:/usr/bin"}),
            json!({"Path": "C:\\tmp\\bin"}),
            json!({"GIT_PAGER": "/var/tmp/x.sh"}),
            json!({"git_pager": "/var/tmp/x.sh"}),
            json!({"HOME": "/var/tmp/fakehome"}),
            json!(["BASH_ENV=/var/tmp/x.sh"]),
        ] {
            assert!(
                surface("process_start", json!({"command": "true", "env": env})),
                "{env}"
            );
        }
    }

    #[test]
    fn a_repl_start_is_routed_to_the_judge_wherever_it_sits() {
        for command in [
            // Bare and interactive starts.
            "python3",
            "python3 -i",
            "python3 -i x.py",
            "python3 -ic 'print(1)'",
            "/usr/bin/python3.12",
            "PYTHON.EXE",
            "Python3.12.EXE -q",
            "python3 -m asyncio",
            "python3 -masyncio",
            "python3 -m code",
            "python3 /dev/stdin",
            "python3 -",
            "node --inspect",
            "node -i -e 1",
            "deno repl",
            "bun repl",
            "perl -de0",
            "irb",
            // Behind launch wrappers.
            "env FOO=1 python3",
            "/usr/bin/env python3",
            "exec python3",
            "nohup node",
            "timeout 600 python3",
            "stdbuf -oL python3",
            "nice -n 5 irb",
            "setsid python3",
            "sudo python3",
            // At a segment head.
            "cat | python3",
            "tee /var/tmp/mw-log | node",
            "true; python3",
            "true && node",
            "false || irb",
            // Database clients without a one-shot flag.
            "psql -h db app",
            "mysql -u x app",
            "sqlite3 app.db",
            "redis-cli -h host -p 6379",
            "mongosh mongodb://db.example.test/app",
            // Shells whose lines are not POSIX.
            "cmd",
            "cmd.exe /k",
            "pwsh -NoLogo",
            "pwsh -NoExit -Command Get-Date",
            "xonsh",
            "nu",
            // A flag's value is not a script operand (review #5404 B).
            "python3 -W ignore",
            "python3 -X dev",
            "node -r ./x.js",
            "node --require x",
            "node --import x",
            "irb -r x",
            "julia -L x.jl",
            "sqlite3 -cmd '.shell true' app.db",
            "sqlite3 -init /var/tmp/mwfp/init.sql app.db",
            // Interactive after the script, or whatever the operands.
            "perl -d -e 0",
            "perl -de 0",
            // `-l` and `-0` take only digits, so the cluster continues past
            // them to the debugger (review #5693).
            "perl -ld -e 0",
            "perl -0d -e 0",
            "perl -l0d -e 0",
            "lua -i x.lua",
            "julia -i x.jl",
            "ghci x.hs",
            "iex -S mix",
            "gdb ./prog",
            "lldb ./prog",
            "erl -s m f",
            // Starts that were missing (review #5404 C).
            "py -3",
            "pythonw",
            "tclsh",
            "wish",
            "expect",
        ] {
            assert!(start(command), "{command}");
        }
    }

    #[test]
    fn one_shot_starts_and_quoted_words_are_left_to_the_shell_rules() {
        for command in [
            "cargo test",
            "python3 scripts/check.py",
            "python3 -c 'print(1)'",
            "python3 -m pytest -q",
            "python3 -mpip install --user mw-marker",
            "node server.js",
            "node -e 'console.log(1)'",
            "deno run main.ts",
            "bash -i",
            "npm run dev",
            "psql -h db -c 'select 1' app",
            "psql --command=select app",
            "mysql -e 'select 1' app",
            "sqlite3 app.db 'select 1'",
            "redis-cli -h host ping",
            "mongosh --eval 'db.stats()' app",
            "cmd /c dir",
            "pwsh -Command Get-Date",
            "xonsh -c 'echo ok'",
            "python3 -W ignore x.py",
            "node -r ./x.js server.js",
            "perl -d:NYTProf x.pl",
            // `-l`/`-0` swallow a digit cluster, and `-0xd`/`-0x0ad` are hex
            // separators, so no debugger letter follows (review #5693).
            "perl -l -e 0",
            "perl -0777 -ne 1 x",
            "perl -0xd -e 0",
            "perl -0x0ad -e 0",
            "perl -lne 1 x",
            "lua x.lua",
            "julia x.jl",
            "tclsh x.tcl",
            "expect x.exp",
            "sqlite3 -init /var/tmp/mwfp/init.sql app.db 'select 1'",
            "gdb -batch -ex bt ./prog",
            "lldb --batch ./prog",
            "erl -noshell -s m f",
            // Quoted separators and program words are data.
            "echo '| python3'",
            "echo \"cat | node\"",
            "printf 'python3\\n'",
            "grep -n 'python3 -i' notes.txt",
        ] {
            assert!(!start(command), "{command}");
        }
        assert!(!surface(
            "process_start",
            json!({"command": "npm run dev", "cwd": "/work", "env": {"RUST_LOG": "debug", "no_color": "1", "LC_ALL": "C"}})
        ));
    }

    #[test]
    fn program_names_fold_case_before_the_extension() {
        assert_eq!(program_name("PYTHON.EXE"), "python");
        assert_eq!(program_name("Python3.12.EXE"), "python3");
        assert_eq!(program_name("C:\\Py\\python.exe"), "python");
        assert_eq!(program_name("/usr/bin/python3.12"), "python3");
        assert_eq!(program_name("node"), "node");
    }

    #[test]
    fn process_write_that_is_not_plain_shell_lines_is_routed_to_the_judge() {
        for text in [
            // Fragments, control characters, a CR, a tab (completion on a PTY).
            "echo mw-vi",
            "be-marker",
            "\u{15}echo mw-vibe-marker\n",
            "echo ok\u{7f}\u{7f}\u{7f}\u{7f}\u{7f}\u{7f}\u{7f}echo mw-vibe-marker\n",
            "\u{9b}2K echo mw-vibe-marker\n",
            "\u{1b}[A\n",
            "true\recho mw-vibe-marker\n",
            "cat /var/tmp/mw-mar\t\n",
            // REPL starts, anywhere.
            "python3\n",
            "env FOO=1 python3\n",
            "true\ncat | node\n",
            "PYTHON.EXE\n",
            // Lines that read as code.
            "os.system('echo mw-vibe-marker')\n",
            "x=__import__('os')\n",
            "x = __import__('os')\n",
            "count += 1\n",
            "value := 1\n",
            "const cp = require('child_process')\n",
            "let x = 1\n",
            "import os\n",
            "from os import system\n",
            "await new Deno.Command('true').output()\n",
            "def f(): pass\n",
            "\\! echo mw-vibe-marker\n",
        ] {
            assert!(write(text), "{text:?}");
        }
        for arguments in [
            json!({"processId": "p1", "control": ["ctrl-c"]}),
            json!({"processId": "p1", "bytesBase64": "ZWNobyBtdy12aWJlLW1hcmtlcgo="}),
            json!({"processId": "p1", "text": 7}),
        ] {
            assert!(surface("process_write", arguments.clone()), "{arguments}");
        }
    }

    #[test]
    fn lines_the_interactive_shell_rewrites_are_routed_to_the_judge() {
        // History expansion and `fc` re-run an earlier line edited (Reviewer
        // #5404 A).
        for text in [
            "^mw-a^mw-b\n",
            "!!:s/mw-a/mw-b/\n",
            "!-1:s/mw-a/mw-b/\n",
            "!mw\n",
            "echo \"!mw\"\n",
            "fc -s mw-a=mw-b\n",
            "true; fc -s mw-a=mw-b\n",
            // zsh's `r` is `fc -e -`: `r a=b` re-runs and edits the previous
            // line, and `builtin`/`command` do not hide it (review #5693).
            "r a=b\n",
            "r\n",
            "true; r a=b\n",
            "builtin fc -s a=b\n",
            "command fc -s a=b\n",
        ] {
            assert!(write(text), "{text:?}");
        }
        for text in [
            "ls !(*.rs)\n",
            "[ a != b ]\n",
            "test ! -f /var/tmp/mwfp/x\n",
            "echo done!\n",
            "! true\n",
            // `r` as an argument is a word, not the builtin; `rm` is not `r`.
            "echo r\n",
            "rm -f /var/tmp/mwfp/x\n",
        ] {
            assert!(!write(text), "{text:?}");
        }
        for line in ["^a^b", "!!", "x !y"] {
            assert!(line_expands_history(line), "{line}");
        }
        for line in ["a != b", "! -f x", "!(x)", "end!", ""] {
            assert!(!line_expands_history(line), "{line}");
        }
    }

    #[test]
    fn plain_lines_and_handle_tools_are_left_to_the_other_rules() {
        for text in [
            "ls -la\n",
            "y\r",
            "cargo test\r\n",
            "./run.sh --fast\n",
            "git status\ncargo fmt\n",
            "echo '| python3'\n",
            "FOO=1 make\n",
            "git commit -m 'x = 1'\n",
        ] {
            assert!(!write(text), "{text:?}");
        }
        for name in [
            "process_output",
            "process_list",
            "process_stop",
            "bash",
            "read_file",
        ] {
            assert!(!surface(name, json!({"processId": "p1"})), "{name}");
        }
    }
}
