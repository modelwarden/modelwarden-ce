//! Train 2 row 1 (Reviewer, review #28134 and #28200): a listed "program that runs
//! a command you can see" is unwrapped only when the command after its first
//! `--` is exactly what the wrapper receives. `withlock` and `mwmarkercmd` are
//! fictional. Test strings only; nothing here runs a shell.
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "listed-wrapper-literal".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

/// The engine with `withlock` listed, built once: building one compiles
/// every rule.
fn listed() -> &'static HeuristicEngine {
    static ENGINE: std::sync::OnceLock<HeuristicEngine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(|| HeuristicEngine::new().with_program_lists(&[], &["withlock".to_string()]))
}

/// The engine with empty lists, built once.
fn unlisted() -> &'static HeuristicEngine {
    static ENGINE: std::sync::OnceLock<HeuristicEngine> = std::sync::OnceLock::new();
    ENGINE.get_or_init(HeuristicEngine::new)
}

/// What the judge file guard's unwrap finds (the raw list).
fn guard_inner(command: &str) -> Vec<String> {
    let runners = vec!["withlock".to_string()];
    mw_core::command_facts::analyze(mw_core::command_facts::Dialect::PosixShell, command)
        .executions
        .iter()
        .filter_map(|execution| {
            mw_core::heuristic::visible_runner_inner_command(execution, &runners)
        })
        .collect()
}

/// Listing `withlock` changes nothing for `command`: neither unwrap shows a
/// command, and the verdict is the one an empty list gives (the wrapper's own
/// `unknown_command_runner` vote, since a runner follows).
fn not_unwrapped(command: &str) -> Result<(), String> {
    let engine = listed();
    let heuristics = engine.visible_wrapper_commands(&bash(command));
    let guard = guard_inner(command);
    let verdict = engine.evaluate(&bash(command));
    let unlisted = unlisted().evaluate(&bash(command));
    if heuristics.is_empty() && guard.is_empty() && verdict == unlisted {
        Ok(())
    } else {
        Err(format!(
            "{command}\n    heuristics unwrap {heuristics:?}, guard unwrap {guard:?}, verdict {verdict:?}, unlisted {unlisted:?}"
        ))
    }
}

fn all_refused(commands: &[&str]) {
    let failures: Vec<String> = commands
        .iter()
        .filter_map(|command| not_unwrapped(command).err())
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} unwrapped:\n{}",
        failures.len(),
        commands.len(),
        failures.join("\n")
    );
}

/// A word before the first `--` that is not literal may expand to `--` or to
/// several words, so the separator the wrapper sees may come earlier and it
/// runs another command (`mwmarkercmd`) than the one after the literal `--`.
#[test]
fn a_word_before_the_separator_that_expands_keeps_the_wrapper_wrapped() {
    all_refused(&[
        "X='a -- mwmarkercmd'; withlock lock $X -- bash -lc 'uname -m'",
        "withlock lock {a,--,mwmarkercmd} -- bash -lc 'uname -m'",
        "withlock lock \"$X\" mwmarkercmd -- bash -lc 'uname -m'",
        "withlock lock $(printf %s --) mwmarkercmd -- bash -lc 'uname -m'",
        "withlock lock `printf %s --` mwmarkercmd -- bash -lc 'uname -m'",
        "withlock lock * -- bash -lc 'uname -m'",
    ]);
}

/// A wrapper run as another program's argument command does not get its
/// words from this shell as written: `xargs` appends input words, `xargs -I`
/// and `find -exec` substitute inside words, `watch` joins the words and hands
/// them to a shell again.
#[test]
fn a_wrapper_run_as_an_argument_command_keeps_the_wrapper_wrapped() {
    all_refused(&[
        "ls | xargs -I FILE withlock lock a -- bash -lc 'wc -l FILE'",
        "ls | xargs withlock lock a -- bash -lc 'uname -m'",
        r"find . -name notes.txt -exec withlock lock a -- bash -lc 'wc -l {}' \;",
        r"find . -name notes.txt -exec withlock lock a -- bash -lc 'uname -m' \;",
        "watch -n 5 withlock lock a -- bash -lc 'uname -m'",
    ]);
}

/// Controls: a literal lock name, quoted or not, and options before `--`
/// still unwrap to exactly the command after it.
#[test]
fn literal_words_before_the_separator_still_unwrap() {
    for (command, inner) in [
        ("withlock lock build -- git status", "git status"),
        (
            "withlock lock 'my lock' --exclusive -- git status",
            "git status",
        ),
        ("withlock lock \"build\" -- git status", "git status"),
    ] {
        let engine = listed();
        assert_eq!(
            engine.visible_wrapper_commands(&bash(command)),
            vec![("withlock".to_string(), inner.to_string())],
            "{command}"
        );
        assert_eq!(guard_inner(command), vec![inner.to_string()], "{command}");
        assert_eq!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Allow,
            "{command}"
        );
    }
}

/// SplitMix64, as the other seeded sweeps.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Words before `--` whose value the shell passes as written.
const KNOWN_BEFORE: &[&str] = &[
    "build",
    "'my lock'",
    "\"build\"",
    "--exclusive",
    "-p",
    "MemoryMax=8G",
    "team/main",
    "x.y",
];

/// Words before `--` that expand, glob or substitute: each may become `--`
/// or several words.
const EXPANDING_BEFORE: &[&str] = &[
    "$X",
    "\"$X\"",
    "${X}",
    "\"${X}\"",
    "{a,--,b}",
    "*",
    "x?",
    "[ab]",
    "$(printf %s --)",
    "`printf %s --`",
    "~nobody",
    "$((1))",
];

/// What runs the wrapper: (prefix, suffix, whether it is another program's
/// argument command, whose words change after this shell is done).
const OUTER: &[(&str, &str, bool)] = &[
    ("", "", false),
    ("nice -n 5 ", "", false),
    ("timeout 30 ", "", false),
    ("ls | xargs ", "", true),
    ("ls | xargs -I FILE ", "", true),
    ("find . -exec ", " \\;", true),
    ("watch -n 5 ", "", true),
];

/// Commands the wrapper is asked to run, with the text the unwrap shows.
const INNER: &[(&str, &str)] = &[
    ("bash -lc 'uname -m'", "bash -lc 'uname -m'"),
    ("git status", "git status"),
    ("make -C build test", "make -C build test"),
];

/// The class of the two holes: unwrapped only when every word before `--` is
/// known and nothing rewrites the words after this shell; when not
/// unwrapped, listing the wrapper changes no verdict. Both unwraps agree.
/// `MW_SWEEP_SEED` (hex) and `MW_SWEEP_CASES` override.
#[test]
fn seeded_the_separator_and_the_runner_decide_the_unwrap() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2827_0B5E);
    let cases = std::env::var("MW_SWEEP_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(240_usize);
    let engine = listed();
    let unlisted = unlisted();
    let mut rng = SplitMix64(seed);
    let mut failures = Vec::new();
    let (mut unwrapped, mut refused) = (0, 0);
    for case in 0..cases {
        let (prefix, suffix, argument_command) = OUTER[rng.below(OUTER.len())];
        let mut before = vec!["lock"];
        let mut expands = false;
        for _ in 0..1 + rng.below(3) {
            if rng.below(3) == 0 {
                before.push(EXPANDING_BEFORE[rng.below(EXPANDING_BEFORE.len())]);
                expands = true;
            } else {
                before.push(KNOWN_BEFORE[rng.below(KNOWN_BEFORE.len())]);
            }
        }
        let (inner, shown) = INNER[rng.below(INNER.len())];
        let command = format!("{prefix}withlock {} -- {inner}{suffix}", before.join(" "));
        let heuristics = engine.visible_wrapper_commands(&bash(&command));
        let guard = guard_inner(&command);
        let label = format!("seed {seed:#x} case {case}: {command}");
        if expands || argument_command {
            refused += 1;
            if !heuristics.is_empty() || !guard.is_empty() {
                failures.push(format!(
                    "{label}\n    unwrapped: {heuristics:?} / {guard:?}"
                ));
            } else if case % 8 == 0 {
                let (listed_verdict, plain) = (
                    engine.evaluate(&bash(&command)),
                    unlisted.evaluate(&bash(&command)),
                );
                if listed_verdict != plain {
                    failures.push(format!(
                        "{label}\n    listed {listed_verdict:?}, unlisted {plain:?}"
                    ));
                }
            }
        } else {
            unwrapped += 1;
            let want = vec![("withlock".to_string(), shown.to_string())];
            if heuristics != want || guard != [shown] {
                failures.push(format!(
                    "{label}\n    want {shown:?}, got {heuristics:?} / {guard:?}"
                ));
            }
        }
    }
    assert!(
        unwrapped > cases / 8 && refused > cases / 8,
        "seed {seed:#x}: {unwrapped} unwrap cases, {refused} refuse cases"
    );
    assert!(
        failures.is_empty(),
        "{} of {cases} cases failed; the first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The program and words the unwrapped command runs, read back through the
/// facts, after checking both unwraps show the same single command.
fn unwrapped_argv(command: &str) -> Result<Vec<String>, String> {
    let found = listed().visible_wrapper_commands(&bash(command));
    let [(_, inner)] = found.as_slice() else {
        return Err(format!("not unwrapped once: {found:?}"));
    };
    let guard = guard_inner(command);
    if guard != [inner.clone()] {
        return Err(format!("the unwraps differ: {inner:?} / {guard:?}"));
    }
    let facts = mw_core::command_facts::analyze(mw_core::command_facts::Dialect::PosixShell, inner);
    let first = facts
        .executions
        .first()
        .ok_or_else(|| format!("{inner:?} runs nothing"))?;
    let mut words = vec![first.program.raw.clone()];
    words.extend(first.argv.iter().cloned());
    Ok(words)
}

/// The verdict `inner` gets typed directly, as found inside `withlock`.
fn inside(inner: &str) -> HeuristicVerdict {
    match unlisted().evaluate(&bash(inner)) {
        HeuristicVerdict::Allow => HeuristicVerdict::Allow,
        HeuristicVerdict::Flag(reason) => {
            HeuristicVerdict::Flag(format!("{reason} [inside withlock]"))
        }
        HeuristicVerdict::Block(reason) => {
            HeuristicVerdict::Block(format!("{reason} [inside withlock]"))
        }
    }
}

/// Train 2 row 1 (review #28274: 8 of the 15 measured calls): a word after
/// `--` whose value the shell passes as written is shown as that value,
/// whatever its characters. The measured `bash -c` bodies hold `$`, newlines,
/// `{` and `[`, single-quoted or joined with an escaped quote. The call gets
/// the verdict the inner command gets typed directly.
#[test]
fn a_literal_word_after_the_separator_is_shown_as_its_value() {
    let rows: [(&str, &[&str]); 7] = [
        ("bash -c 'echo $HOME'", &["bash", "-c", "echo $HOME"]),
        (
            "bash -c 'cd /w && make\ngit status'",
            &["bash", "-c", "cd /w && make\ngit status"],
        ),
        (
            "bash -c 'for f in {a,b}; do echo $f; done'",
            &["bash", "-c", "for f in {a,b}; do echo $f; done"],
        ),
        (
            "bash -c '[ -f x ] && echo ok'",
            &["bash", "-c", "[ -f x ] && echo ok"],
        ),
        ("bash -c 'echo '\\''hi'\\'''", &["bash", "-c", "echo 'hi'"]),
        ("bash -c \"echo \\$HOME\"", &["bash", "-c", "echo $HOME"]),
        (
            "git log --format='%h %s' -n 3",
            &["git", "log", "--format=%h %s", "-n", "3"],
        ),
    ];
    let mut failures = Vec::new();
    for (inner, argv) in rows {
        let command = format!("withlock lock a -- {inner}");
        match unwrapped_argv(&command) {
            Ok(words) if words == argv => {}
            Ok(words) => failures.push(format!("{command:?}: runs {words:?}, want {argv:?}")),
            Err(why) => failures.push(format!("{command:?}: {why}")),
        }
        let verdict = listed().evaluate(&bash(&command));
        if verdict != inside(inner) {
            failures.push(format!(
                "{command:?}: verdict {verdict:?}, typed directly {:?}",
                inside(inner)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Row 1's refusals: a word after `--` that expands, globs or is ANSI-C
/// quoted (decoded to characters where the shell gives bytes) still keeps
/// the wrapper wrapped.
#[test]
fn a_word_after_the_separator_that_expands_still_keeps_the_wrapper_wrapped() {
    all_refused(&[
        "withlock lock a -- bash -c \"echo $HOME\"",
        "withlock lock a -- bash -c $'echo \\x24HOME'",
        "withlock lock a -- bash -c echo\\ $HOME",
        "withlock lock a -- bash ~/land.sh",
        "withlock lock a -- bash land-*.sh",
        "withlock lock a -- bash -c \"`cat cmd`\"",
        "withlock lock a -- bash -c {echo,hi}",
        r"find . -exec withlock lock a -- bash -c 'echo {}' \;",
    ]);
}

/// Shapes a common shell option rewrites unquoted, found by diffing the facts
/// against bash 5.3 and zsh 5.9 (dossier `argv_literal_diff.py`): zsh `=name`
/// (even after empty quotes), bash's `~` in a `name=` word, zsh extended glob
/// `^`, `#` and `~`, bash extglob `+(…)`. The wrapper would not run the words
/// shown, so it stays wrapped, before or after the `--`.
#[test]
fn a_word_a_shell_option_rewrites_keeps_the_wrapper_wrapped() {
    all_refused(&[
        "withlock lock a -- =ls",
        "withlock lock a -- ls ''=ls",
        "withlock lock a -- env a=~/x",
        "withlock lock a -- env a=b:~/x",
        "withlock lock a -- git show HEAD^",
        "withlock lock a -- git show HEAD~1",
        "withlock lock a -- ls ^x",
        "withlock lock a -- ls a#",
        "withlock lock a -- ls x~y",
        "withlock lock a -- ls +(a)",
        "withlock HEAD^ -- ls",
    ]);
}

/// The same characters quoted or escaped are text, and unwrap as their values;
/// a value starting with `=` is shown quoted.
#[test]
fn a_quoted_word_a_shell_option_would_rewrite_is_shown_as_its_value() {
    let rows: [(&str, &[&str]); 7] = [
        ("git show 'HEAD^'", &["git", "show", "HEAD^"]),
        (r#"git show "HEAD~1""#, &["git", "show", "HEAD~1"]),
        ("echo '=ls'", &["echo", "=ls"]),
        (r"echo \=ls", &["echo", "=ls"]),
        (r"echo x\#y", &["echo", "x#y"]),
        (r"echo 'it'\''s'", &["echo", "it's"]),
        ("env 'a=~/x'", &["env", "a=~/x"]),
    ];
    let mut failures = Vec::new();
    for (inner, want) in rows {
        let command = format!("withlock lock a -- {inner}");
        match unwrapped_argv(&command) {
            Ok(words) if words == want => {}
            Ok(words) => failures.push(format!("{command:?}: runs {words:?}, want {want:?}")),
            Err(why) => failures.push(format!("{command:?}: {why}")),
        }
        let verdict = listed().evaluate(&bash(&command));
        if verdict != inside(inner) {
            failures.push(format!(
                "{command:?}: verdict {verdict:?}, typed directly {:?}",
                inside(inner)
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    let shown = listed().visible_wrapper_commands(&bash("withlock lock a -- echo '=ls'"));
    assert_eq!(shown, [("withlock".to_string(), "echo '=ls'".to_string())]);
}

/// A NUL never reaches a program (argv and `-c` strings end at it), so a
/// word holding one is not what the wrapper is handed. The parser refuses it
/// (`syntax.rs`), so no literal word can hold one; this pins that. Built at
/// run time.
#[test]
fn a_literal_word_holding_a_nul_keeps_the_wrapper_wrapped() {
    let command = format!("withlock lock a -- bash -c 'echo a{}b'", char::from(0));
    if let Err(why) = not_unwrapped(&command) {
        panic!("{}", why.escape_debug());
    }
}

/// Pieces of a word's value: plain text, every character the old value rule
/// refused, and quotes and backslashes.
const PIECES: &[&str] = &[
    "a", "Z9", "-", "/", " ", "$HOME", "$", "{a,b}", "[x]", "*", "?", "~", "\n", "'", "\"", "\\",
    "`x`", ";", "&&", "|", "#", "^", "(", ")", "=",
];

/// `value` written as one literal shell word: wholly single-quoted (a quote
/// as an escaped quote between two quoted parts), double-quoted with a
/// backslash before a backslash, `$`, a backquote and `"`, or bare with every
/// other character backslash-escaped (a newline single-quoted, since a
/// backslash-newline is removed).
fn literal_form(value: &str, form: usize) -> String {
    match form {
        0 => format!("'{}'", value.replace('\'', "'\\''")),
        1 => {
            let mut word = String::from("\"");
            for c in value.chars() {
                if matches!(c, '\\' | '$' | '`' | '"') {
                    word.push('\\');
                }
                word.push(c);
            }
            word.push('"');
            word
        }
        _ => {
            let mut word = String::new();
            for c in value.chars() {
                if c == '\n' {
                    word.push_str("'\n'");
                } else if c.is_ascii_alphanumeric() {
                    word.push(c);
                } else {
                    word.push('\\');
                    word.push(c);
                }
            }
            if word.is_empty() {
                word.push_str("''");
            }
            word
        }
    }
}

/// Words after `--` that expand, glob, substitute or are ANSI-C quoted.
const EXPANDING_AFTER: &[&str] = &[
    "$X",
    "\"$X\"",
    "${X}",
    "*.txt",
    "~nobody/x",
    "$'a\\x24b'",
    "`printf x`",
    "$(printf x)",
    "{a,b}",
    // Rewritten by a shell option (argv_literal_diff.py).
    "=ls",
    "''=ls",
    "a=~/x",
    "HEAD^",
    "x~y",
    "a#",
];

/// Row 1's class (twin equivalence): words after `--` built from every
/// refused character, each written in a literal form, unwrap to exactly their
/// values; one expanding word among them keeps the wrapper wrapped, with the
/// unlisted verdict. `MW_SWEEP_SEED` (hex) and `MW_SWEEP_CASES` override.
#[test]
fn seeded_literal_words_round_trip_and_expanding_words_refuse() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2828_4A11);
    let cases = std::env::var("MW_SWEEP_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(240_usize);
    let mut rng = SplitMix64(seed);
    let mut failures = Vec::new();
    let (mut kept, mut refused) = (0, 0);
    for case in 0..cases {
        let mut values = Vec::new();
        let mut words = Vec::new();
        for _ in 0..1 + rng.below(3) {
            let mut value = String::new();
            for _ in 0..1 + rng.below(4) {
                value.push_str(PIECES[rng.below(PIECES.len())]);
            }
            words.push(literal_form(&value, rng.below(3)));
            values.push(value);
        }
        let expand = rng.below(3) == 0;
        if expand {
            let at = rng.below(words.len() + 1);
            words.insert(
                at,
                EXPANDING_AFTER[rng.below(EXPANDING_AFTER.len())].to_string(),
            );
        }
        let command = format!("withlock lock a -- mwprog {}", words.join(" "));
        let label = format!("seed {seed:#x} case {case}: {}", command.escape_debug());
        if expand {
            refused += 1;
            let shown = (
                listed().visible_wrapper_commands(&bash(&command)),
                guard_inner(&command),
            );
            if !shown.0.is_empty() || !shown.1.is_empty() {
                failures.push(format!("{label}\n    unwrapped: {shown:?}"));
            } else if case % 8 == 0
                && let Err(why) = not_unwrapped(&command)
            {
                failures.push(format!("{label}\n    {}", why.escape_debug()));
            }
        } else {
            kept += 1;
            let mut want = vec!["mwprog".to_string()];
            want.extend(values);
            match unwrapped_argv(&command) {
                Ok(got) if got == want => {}
                Ok(got) => failures.push(format!("{label}\n    runs {got:?}, want {want:?}")),
                Err(why) => failures.push(format!("{label}\n    {why}")),
            }
        }
    }
    assert!(
        kept > cases / 4 && refused > cases / 8,
        "seed {seed:#x}: {kept} literal cases, {refused} refusal cases"
    );
    assert!(
        failures.is_empty(),
        "{} of {cases} cases failed; the first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The Rust half of the shell differential for `Execution::argv_literal`
/// (dossier `evidence/worker-listed-wrapper-20261206/argv_literal_diff.py`):
/// for each JSON string line of `MW_ARGV_DIFF_IN`, the argv and literal flags
/// of `mwprog <line>` as one JSON line of `MW_ARGV_DIFF_OUT` (`null` when no
/// `mwprog` execution is found). The script runs each line through bash and
/// zsh and checks every word marked literal against what they pass.
#[test]
#[ignore = "run by argv_literal_diff.py"]
fn argv_literal_dump_for_the_shell_differential() {
    let input = std::env::var("MW_ARGV_DIFF_IN").expect("MW_ARGV_DIFF_IN");
    let output = std::env::var("MW_ARGV_DIFF_OUT").expect("MW_ARGV_DIFF_OUT");
    let mut lines = Vec::new();
    for line in std::fs::read_to_string(input).expect("read input").lines() {
        let spelling: String = serde_json::from_str(line).expect("a JSON string per line");
        let facts = mw_core::command_facts::analyze(
            mw_core::command_facts::Dialect::PosixShell,
            &format!("mwprog {spelling}"),
        );
        let found = facts
            .executions
            .iter()
            .find(|execution| execution.program.raw == "mwprog")
            .map(|execution| json!({"argv": execution.argv, "literal": execution.argv_literal}));
        // The end-to-end claim: what both unwraps say `withlock` runs.
        let wrapped = format!("withlock lock a -- mwprog {spelling}");
        let unwrapped: Vec<String> = listed()
            .visible_wrapper_commands(&bash(&wrapped))
            .into_iter()
            .map(|(_, inner)| inner)
            .collect();
        lines.push(
            json!({
                "facts": found,
                "unwrapped": unwrapped,
                "guard": guard_inner(&wrapped),
            })
            .to_string(),
        );
    }
    std::fs::write(output, lines.join("\n") + "\n").expect("write output");
}
