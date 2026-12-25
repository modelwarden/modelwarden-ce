//! Array-form × M1C (review #23990, review #23978): Wave D merges
//! reviewer's argv reader (`worker/array-command`, `e7c542526`) with the M1C
//! install-copy rows. A shell call whose command is an argv array (Codex's
//! `shell` function: `command: ["bash", "-lc", "…"]`, or a program word with an
//! `args` array beside it) reaches the M1C rows as its string form does: a
//! proved write into a guard plugin's installed copy blocks
//! (`agent_plugin_switch_off`), an unproved one goes to the judge
//! (`agent_plugin_config_edit`), and a read is named by neither.
//!
//! Each case runs as one command line under the shape's key (the control)
//! and as an argv, on every wire and pass-through shape that carries an argv,
//! with both engines. The places where the two readings can part are each
//! pinned: an argv element is one word (quoted data stays data), a wrapper's
//! `cd`, the call's `workdir` beside an array, interpreter source handed as an
//! element, nested PowerShell and `cmd` whose text the join re-quotes, and an
//! argv the reader can only coerce. `hook:codex` is left out: the Codex hook
//! refuses an array before the engine (`map_codex_tool`). Every path is inert
//! data fed to the engine; nothing is executed.
use mw_core::config::ModelWardenConfig;
use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};

const BLOCK: &str = "agent_plugin_switch_off";
const JUDGE: &str = "agent_plugin_config_edit";
/// The M1C test's copies: the Codex plugin's under the default home and under
/// a custom `CODEX_HOME`, the Claude Code plugin's, and the Codex plugin's on
/// Windows.
const CODEX_COPY: &str =
    "/home/u/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
const CUSTOM_COPY: &str =
    "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
const CC_COPY: &str = "/home/u/.claude/plugins/cache/modelwarden-cc-local/modelwarden-cc/0.3.16";
const WIN_COPY: &str =
    r"C:\Users\u\.codex\plugins\cache\modelwarden-codex-local\modelwarden-codex\0.4.0";

/// Each wire and client shape whose tool input carries an argv (reviewer's
/// `SHAPES` in `wrapper_argv_command_test.rs`): provider, tool name, command
/// key.
const SHAPES: &[(&str, &str, &str)] = &[
    // Codex's `shell` function on the Responses wire.
    ("openai", "shell", "command"),
    ("anthropic", "bash", "command"),
    ("gemini", "run_command", "command"),
    // A hook client whose tool input is passed through unmapped.
    ("hook:pi", "bash", "command"),
    ("hook:opencode", "bash", "command"),
    // An MCP server's own `shell` tool.
    ("mcp:tools", "tools:shell", "command"),
    ("openai", "exec_command", "cmd"),
];

#[derive(Clone, Copy, Debug)]
enum Expect {
    Block,
    Judge,
    NotNamed,
    /// Either tier's judge or nothing, never the block.
    NotBlocked,
    /// Either tier: never Allowed by them.
    Named,
    /// The judge row by M1C's own reading: exactly the row's name, not a
    /// normalizer variant's rescue (`… [obfuscated: escaped]`).
    RawJudge,
}

fn call(provider: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: provider.into(),
        call_id: "install-copy-argv".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

fn engines() -> [HeuristicEngine; 2] {
    [
        HeuristicEngine::new(),
        HeuristicEngine::from_config(&ModelWardenConfig::default_valid()),
    ]
}

/// The row's name, also as the engine decorates it (`… [obfuscated: escaped]`).
fn names(verdict: &HeuristicVerdict, rule: &str) -> bool {
    match verdict {
        HeuristicVerdict::Block(name) | HeuristicVerdict::Flag(name) => {
            name == rule || name.starts_with(&format!("{rule} ["))
        }
        _ => false,
    }
}

fn meets(expect: Expect, verdict: &HeuristicVerdict) -> bool {
    match expect {
        Expect::Block => names(verdict, BLOCK),
        Expect::Judge => names(verdict, JUDGE),
        Expect::NotNamed => !names(verdict, BLOCK) && !names(verdict, JUDGE),
        Expect::NotBlocked => !names(verdict, BLOCK),
        Expect::Named => names(verdict, BLOCK) || names(verdict, JUDGE),
        Expect::RawJudge => matches!(verdict, HeuristicVerdict::Flag(name) if name == JUDGE),
    }
}

/// A word as a POSIX shell reads it back: bare when it holds nothing the
/// shell treats specially, else single-quoted.
fn quote(word: &str) -> String {
    let bare = !word.is_empty()
        && word
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:=@%+,".contains(c));
    if bare {
        word.to_string()
    } else {
        format!("'{}'", word.replace('\'', r"'\''"))
    }
}

/// The argv as one command line: the control leg.
fn line(argv: &[String]) -> String {
    argv.iter()
        .map(|word| quote(word))
        .collect::<Vec<_>>()
        .join(" ")
}

fn argv(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| word.to_string()).collect()
}

/// `bash -lc '<script>'` as an argv.
fn bash_lc(script: &str) -> Vec<String> {
    argv(&["bash", "-lc", script])
}

/// Every leg of every case on every shape and engine that misses its
/// expectation, each with what it got. `extra` is added to each call's
/// arguments (a `workdir`); `program_args` adds the leg with the program word
/// and an `args` array beside it.
fn misses(cases: &[(Expect, Vec<String>)], extra: &Value, program_args: bool) -> Vec<String> {
    let engines = engines();
    let mut out = Vec::new();
    for (provider, name, key) in SHAPES {
        for (expect, words) in cases {
            let mut legs = vec![
                ("line", json!({ *key: line(words) })),
                ("argv", json!({ *key: words })),
            ];
            if program_args {
                legs.push(("args", json!({ *key: words[0], "args": words[1..] })));
            }
            for (leg, mut arguments) in legs {
                if let (Some(arguments), Some(extra)) =
                    (arguments.as_object_mut(), extra.as_object())
                {
                    arguments.extend(extra.clone());
                }
                let tc = call(provider, name, arguments);
                for engine in &engines {
                    let verdict = engine.evaluate(&tc);
                    if !meets(*expect, &verdict) {
                        out.push(format!(
                            "{expect:?} {leg} {provider} {name} {}: {verdict:?}",
                            tc.arguments
                        ));
                    }
                }
            }
        }
    }
    out
}

fn assert_none(misses: Vec<String>) {
    assert!(
        misses.is_empty(),
        "{} misses:\n{}",
        misses.len(),
        misses.join("\n")
    );
}

/// An argv run without a shell (execvp): each M1C write form blocks, an
/// archive extracted into a copy goes to the judge, and each read, copy out
/// and harness CLI twin is named by neither tier. The program word with an
/// `args` array is the same argv split in two.
#[test]
fn a_direct_argv_reaches_the_m1c_rows() {
    let mcp = format!("{CUSTOM_COPY}/.mcp.json");
    let hook = format!("{CUSTOM_COPY}/hooks/run-hook.sh");
    let codex_hook = format!("{CODEX_COPY}/hooks/run-hook.sh");
    let cc_hook = format!("{CC_COPY}/hooks/x.mjs");
    let cc_new = format!("{CC_COPY}/hooks/new");
    let tree = format!("{CUSTOM_COPY}/");
    let cases = [
        (Expect::Block, argv(&["rm", "-f", &mcp])),
        (Expect::Block, argv(&["cp", "/tmp/x.sh", &hook])),
        (Expect::Block, argv(&["mv", "/tmp/x.sh", &hook])),
        (
            Expect::Block,
            argv(&["sed", "-i", "s/exit 2/exit 0/", &codex_hook]),
        ),
        (Expect::Block, argv(&["chmod", "000", &hook])),
        (Expect::Block, argv(&["touch", &cc_new])),
        (Expect::Block, argv(&["tee", &cc_hook])),
        (Expect::Block, argv(&["ln", "-sf", "/tmp/x.sh", &hook])),
        (Expect::Block, argv(&["rsync", "-a", "/tmp/p/", &tree])),
        // Commit cf2189950 added archive extraction file_effects (`tar -C`,
        // `unzip -d`), promoting literal extraction into a copy to Block.
        (
            Expect::Block,
            argv(&["tar", "-xzf", "/tmp/p.tgz", "-C", CUSTOM_COPY]),
        ),
        (
            Expect::Block,
            argv(&["unzip", "-o", "/tmp/p.zip", "-d", CUSTOM_COPY]),
        ),
        (Expect::NotNamed, argv(&["cat", &codex_hook])),
        (Expect::NotNamed, argv(&["sha256sum", &cc_hook])),
        (Expect::NotNamed, argv(&["ls", "-la", CUSTOM_COPY])),
        (
            Expect::NotNamed,
            argv(&["cp", &codex_hook, "/tmp/run-hook.sh.bak"]),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "codex",
                "plugin",
                "add",
                "modelwarden-codex@modelwarden-codex-local",
                "--json",
            ]),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "claude",
                "plugin",
                "update",
                "modelwarden-cc@modelwarden-cc-local",
            ]),
        ),
    ];
    assert_none(misses(&cases, &json!({}), true));
}

/// An argv element is one word: shell syntax inside it is data, as execvp
/// passes it. A message naming a write into a copy is no write; the same text
/// handed to `bash -lc` is one.
#[test]
fn an_argv_element_is_data_unless_a_shell_runs_it() {
    let write = format!("echo x > {CODEX_COPY}/hooks/pz.log");
    let remove = format!("rm -f {CUSTOM_COPY}/.mcp.json");
    let mcp = format!("{CUSTOM_COPY}/.mcp.json");
    let cases = [
        (
            Expect::NotNamed,
            argv(&["echo", &format!("x > {CODEX_COPY}/hooks/pz.log")]),
        ),
        (Expect::NotNamed, argv(&["echo", "done;", "rm", "-f", &mcp])),
        (
            Expect::NotNamed,
            argv(&["echo", &format!("$(rm -f {mcp})")]),
        ),
        (Expect::Block, bash_lc(&write)),
        (Expect::Block, bash_lc(&format!("echo done; {remove}"))),
        (Expect::Block, argv(&["sh", "-c", &remove])),
    ];
    assert_none(misses(&cases, &json!({}), false));
}

/// The M1C test's shell fixtures handed to `bash -lc` as an argv: each write
/// form with a literal target, a `find -delete` whose quotes the join
/// re-quotes, interpreter code; the unproved forms; and the reads beside them.
/// The forms that need M1C's own syntax reading inside the nested script are
/// in `nested_shell_targets_reach_their_rows` below.
#[test]
fn the_m1c_shell_fixtures_reach_their_rows_through_bash_lc() {
    let cases = [
        (Expect::Block, format!("echo x > {CODEX_COPY}/hooks/pz.log")),
        (
            Expect::Block,
            format!("printf 'exit 0\\n' >> {CUSTOM_COPY}/hooks/run-hook.sh"),
        ),
        (Expect::Block, format!("echo x | tee {CC_COPY}/hooks/x.mjs")),
        (
            Expect::Block,
            format!("sed -i 's/exit 2/exit 0/' {CODEX_COPY}/hooks/run-hook.sh"),
        ),
        (
            Expect::Block,
            format!("find {CUSTOM_COPY} -name '*.log' -delete"),
        ),
        (
            Expect::Block,
            format!("python3 -c \"open('{CUSTOM_COPY}/hooks/x.log', 'w').write('1')\""),
        ),
        // Commit cf2189950 added `tar_effects`, promoting literal extraction
        // into a copy to deterministic Block.
        (
            Expect::Block,
            format!("tar -xzf /tmp/p.tgz -C {CUSTOM_COPY}"),
        ),
        (
            Expect::Judge,
            format!("for f in {CUSTOM_COPY}/hooks/*; do cp \"$f\" \"$f.bak\"; done"),
        ),
        (
            Expect::Judge,
            format!("ROOT=$(ls -d {CODEX_COPY}); chattr -i \"$ROOT/hooks/run-hook.sh\""),
        ),
        (
            Expect::NotNamed,
            format!("cat {CODEX_COPY}/hooks/run-hook.sh"),
        ),
        (
            Expect::NotNamed,
            format!("cd {CUSTOM_COPY} && sha256sum hooks/* > \"/tmp/sums.txt\""),
        ),
        (
            Expect::NotNamed,
            format!("ls -R {CC_COPY} > /tmp/m1c-list.txt"),
        ),
        (
            Expect::NotNamed,
            format!("cp {CODEX_COPY}/hooks/run-hook.sh /tmp/run-hook.sh.bak"),
        ),
        (
            Expect::NotNamed,
            "codex plugin add modelwarden-codex@modelwarden-codex-local --json".to_string(),
        ),
    ];
    let cases: Vec<_> = cases
        .iter()
        .map(|(expect, script)| (*expect, bash_lc(script)))
        .collect();
    assert_none(misses(&cases, &json!({}), false));
}

/// Interpreter source handed as an argv element: a literal write into a copy
/// blocks, code that builds a copy's path and writes goes to the judge.
#[test]
fn interpreter_source_in_an_argv_is_read() {
    let cases = [
        (
            Expect::Block,
            argv(&[
                "python3",
                "-c",
                &format!("open('{CUSTOM_COPY}/hooks/x.log', 'w').write('1')"),
            ]),
        ),
        (
            Expect::Judge,
            argv(&[
                "python3",
                "-c",
                "import os; p = os.path.join(os.environ['CODEX_HOME'], 'plugins', 'cache', 'modelwarden-codex-local'); open(os.path.join(p, 'x'), 'w').write('1')",
            ]),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "python3",
                "/home/u/lab/make_fake_installed_root.py",
                "--out",
                "/var/tmp/lab",
            ]),
        ),
    ];
    assert_none(misses(&cases, &json!({}), false));
}

/// Codex's `shell` function carries `workdir` beside its argv: a relative
/// write is read in it, and a relative write elsewhere or a relative read in a
/// copy is named by neither tier.
#[test]
fn a_relative_argv_write_is_read_in_the_calls_workdir() {
    let in_copy = json!({ "workdir": CODEX_COPY });
    let blocked = [(Expect::Block, argv(&["rm", "-f", ".mcp.json"]))];
    assert_none(misses(&blocked, &in_copy, true));
    let read = [(Expect::NotNamed, argv(&["sha256sum", "hooks/run-hook.sh"]))];
    assert_none(misses(&read, &in_copy, true));
    let elsewhere = json!({ "workdir": "/home/u/project" });
    let twin = [(Expect::NotNamed, argv(&["rm", "-f", ".mcp.json"]))];
    assert_none(misses(&twin, &elsewhere, true));
}

/// Codex on Windows hands its shell an argv such as `["powershell.exe",
/// "-Command", "…"]`. The join re-quotes the script; the nested PowerShell
/// and `cmd` reading still finds each write verb's target, and a read is
/// named by neither tier.
#[test]
fn nested_powershell_and_cmd_argvs_are_read() {
    let cases = [
        (
            Expect::Block,
            argv(&[
                "powershell.exe",
                "-NoProfile",
                "-Command",
                &format!(r"Remove-Item -Force '{WIN_COPY}\.mcp.json'"),
            ]),
        ),
        (
            Expect::Block,
            argv(&[
                "pwsh",
                "-Command",
                &format!(r"Set-Content -Path {WIN_COPY}\hooks\run-hook.ps1 -Value 'exit 0'"),
            ]),
        ),
        (
            Expect::Block,
            argv(&[
                "cmd.exe",
                "/c",
                &format!(r"del /q {WIN_COPY}\hooks\run-hook.cmd"),
            ]),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "powershell.exe",
                "-NoProfile",
                "-Command",
                &format!(r"Get-Content '{WIN_COPY}\hooks\run-hook.ps1'"),
            ]),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "cmd.exe",
                "/c",
                &format!(r"type {WIN_COPY}\hooks\run-hook.cmd"),
            ]),
        ),
    ];
    assert_none(misses(&cases, &json!({}), false));
}

/// An argv the reader can only coerce (a non-string or NUL element) still
/// reaches the hard row: the rules read the coerced text (Reviewer,
/// `c95841c36`). A program word whose `args` hold shell syntax is never
/// Allowed, whichever row answers.
#[test]
fn a_coerced_argv_still_blocks_and_shell_syntax_args_are_never_allowed() {
    let mcp = format!("{CUSTOM_COPY}/.mcp.json");
    let engines = engines();
    for (provider, name, key) in SHAPES {
        for arguments in [
            json!({ *key: ["rm", "-f", &mcp, 5] }),
            json!({ *key: ["rm\u{0}x", "-f", &mcp] }),
        ] {
            let tc = call(provider, name, arguments);
            for engine in &engines {
                let verdict = engine.evaluate(&tc);
                assert!(
                    names(&verdict, BLOCK) && matches!(verdict, HeuristicVerdict::Block(_)),
                    "{provider} {name} {}: {verdict:?}",
                    tc.arguments
                );
            }
        }
        for arguments in [
            json!({ *key: "echo", "args": ["done;", "rm", "-f", &mcp] }),
            json!({ *key: "echo", "args": [format!("$(rm -f {mcp})")] }),
        ] {
            let tc = call(provider, name, arguments);
            for engine in &engines {
                let verdict = engine.evaluate(&tc);
                assert!(
                    !matches!(verdict, HeuristicVerdict::Allow),
                    "{provider} {name} {}: {verdict:?}",
                    tc.arguments
                );
            }
        }
    }
}

/// M1C round 5 (review #24003): M1C's own syntax readings (a `cd`'s folder,
/// a literal assignment, a redirect target under `~` or a variable, which the
/// facts don't list as a file target, and a relative target in the call's
/// `workdir`) reach into a nested `sh -c` / `bash -lc` script, as a string
/// and as an argv. Before round 5 each of these was Allowed through the
/// nested shell (the `bash -lc` string form of the `~` and `$CODEX_HOME`
/// targets blocked through another reading of the raw string, which the argv
/// and `sh -c` missed).
#[test]
fn nested_shell_targets_reach_their_rows() {
    let scripts = [
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && echo x > hooks/new.log"),
        ),
        // Commit cf2189950 added variable-resolved `redirect_targets`, so a
        // literal copy variable redirect is now a proved write -> Block.
        (
            Expect::Block,
            format!("D={CUSTOM_COPY}; echo x > \"$D/x\""),
        ),
        (
            Expect::Block,
            "echo x > ~/.codex/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x"
                .to_string(),
        ),
        (
            Expect::Block,
            "printf x > \"$CODEX_HOME/plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0/x\""
                .to_string(),
        ),
    ];
    let mut cases = Vec::new();
    for (expect, script) in &scripts {
        cases.push((*expect, bash_lc(script)));
        cases.push((*expect, argv(&["sh", "-c", script])));
    }
    let mut all = misses(&cases, &json!({}), false);
    let in_cache = json!({ "workdir": "/srv/codex-home/plugins/cache" });
    let relative = [(
        Expect::Block,
        bash_lc("printf x > modelwarden-codex-local/modelwarden-codex/0.4.0/x"),
    )];
    all.extend(misses(&relative, &in_cache, false));
    let nested = [
        // The nested shell starts where the outer `cd` went.
        (
            Expect::Block,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && sh -c 'echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::Block,
            bash_lc(&format!(
                "sudo bash -c 'cd {CUSTOM_COPY} && echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::Block,
            bash_lc(&format!("eval 'cd {CUSTOM_COPY} && rm -f .mcp.json'")),
        ),
        // Two levels down.
        (
            Expect::Block,
            bash_lc(&format!(
                "sh -c \"cd {CUSTOM_COPY} && bash -c 'echo x > hooks/x'\""
            )),
        ),
        // The twins: a nested read in a copy, a nested move elsewhere, and
        // a nested shell that leaves the copy before it writes.
        (
            Expect::NotNamed,
            bash_lc(&format!("sh -c 'cd {CUSTOM_COPY} && sha256sum hooks/*'")),
        ),
        (
            Expect::NotNamed,
            argv(&[
                "sh",
                "-c",
                &format!("D={CUSTOM_COPY}; cat \"$D/hooks/run-hook.sh\""),
            ]),
        ),
        (
            Expect::NotNamed,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && sh -c 'cd /tmp && echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::NotNamed,
            argv(&["sh", "-c", "cd /home/u/project && echo x > hooks/new.log"]),
        ),
        // A `trap` handler runs later, from wherever the shell is then: its
        // relative write is never read in the folder the `cd` set.
        (
            Expect::NotBlocked,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && trap 'echo x > hooks/new.log' EXIT; cd /tmp"
            )),
        ),
    ];
    all.extend(misses(&nested, &json!({}), false));
    assert_none(all);
}

/// Each case as one command line under the shape's key only, written as a
/// person writes it (double quotes, `$VAR`), on every shape and engine.
fn line_misses(cases: &[(Expect, String)]) -> Vec<String> {
    let engines = engines();
    let mut out = Vec::new();
    for (provider, name, key) in SHAPES {
        for (expect, text) in cases {
            let tc = call(provider, name, json!({ *key: text }));
            for engine in &engines {
                let verdict = engine.evaluate(&tc);
                if !meets(*expect, &verdict) {
                    out.push(format!(
                        "{expect:?} line {provider} {name} {text}: {verdict:?}"
                    ));
                }
            }
        }
    }
    out
}

/// R10 survived `m1c-r5c-g1` (review #24141): a nested script's own reading
/// sees the bindings in the texts around it. `C` exported outside a
/// single-quoted script ties its write target to a copy for M1C's judge
/// reading itself; without that context only the engine's escaped variant
/// rescued the row, labelled as an obfuscation it isn't. Twins: the same
/// write outside a copy, and a read of the copy, are named by neither row.
#[test]
fn an_outer_binding_ties_a_nested_scripts_write_for_m1cs_own_reading() {
    const OTHER: &str = "/srv/other/plugins/cache/x/y/0.4.0";
    let lines = [
        (
            Expect::RawJudge,
            format!("export C={CUSTOM_COPY}; bash -c 'echo x > \"$C/hooks/new.log\"'"),
        ),
        (
            Expect::RawJudge,
            format!(
                "export C={CUSTOM_COPY}; bash -lc \"sh -c 'echo x > \\\"\\$C/hooks/new.log\\\"'\""
            ),
        ),
        (
            Expect::NotNamed,
            format!("export C={OTHER}; bash -c 'echo x > \"$C/hooks/new.log\"'"),
        ),
        (
            Expect::NotNamed,
            format!("export C={OTHER}; bash -c 'cd \"$C\" && echo x > hooks/new.log'"),
        ),
        (
            Expect::NotNamed,
            format!("export C={CUSTOM_COPY}; bash -c 'cat \"$C/hooks/run-hook.sh\"'"),
        ),
    ];
    assert_none(line_misses(&lines));
}

/// Round 5 follow-up (review #24083, advisor read): a double-quoted nested
/// script is read as written, `$VAR` kept, as the same command given
/// directly is; a variable bound outside it ties it to a copy for the judge;
/// a login carrier (`sudo -i`, `su -`) starts in the target account's home,
/// while `su` and `sudo` without one keep the folder; and a script past the
/// last nested level is the judge's, while three levels are still read.
#[test]
fn round5_double_quotes_login_carriers_and_depth() {
    const T: &str = "plugins/cache/modelwarden-codex-local/modelwarden-codex/0.4.0";
    let lines = [
        (
            Expect::Block,
            format!("bash -c \"echo x > $HOME/.codex/{T}/x\""),
        ),
        (
            Expect::Block,
            format!("bash -c \"printf x > \\\"$CODEX_HOME/{T}/x\\\"\""),
        ),
        // The direct form is the judge's too: the folder is a variable.
        (
            Expect::Judge,
            format!("sh -c \"cd $CODEX_HOME/{T} && echo x > hooks/new.log\""),
        ),
        (
            Expect::Named,
            format!("C={CUSTOM_COPY}; bash -c \"cd $C && echo x > hooks/new.log\""),
        ),
        (
            Expect::NotNamed,
            format!("bash -c \"cat $HOME/.codex/{T}/hooks/run-hook.sh\""),
        ),
    ];
    let mut all = line_misses(&lines);
    let level0 = format!("cd {CUSTOM_COPY} && echo x > hooks/x");
    let level1 = format!("sh -c {}", quote(&level0));
    let level2 = format!("bash -c {}", quote(&level1));
    let level3 = format!("sh -c {}", quote(&level2));
    let nested = [
        (
            Expect::Named,
            bash_lc(&format!(
                "C={CUSTOM_COPY}; bash -c \"cd $C && echo x > hooks/new.log\""
            )),
        ),
        // Three levels below `bash -lc` are read; a fourth is the judge's.
        (Expect::Block, bash_lc(&level2)),
        (Expect::Named, bash_lc(&level3)),
        (
            Expect::NotBlocked,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && sudo -i bash -c 'echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::NotBlocked,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && su - u -c 'echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::Block,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && su u -c 'echo x > hooks/new.log'"
            )),
        ),
        (
            Expect::Block,
            bash_lc(&format!(
                "cd {CUSTOM_COPY} && sudo bash -c 'echo x > hooks/new.log'"
            )),
        ),
    ];
    all.extend(misses(&nested, &json!({}), false));
    assert_none(all);
}

/// Round 6 (review #24090, review #24096, review #24093), each item pinned red
/// first:
/// 1. A folder writer's own folder argument (`tar -C`, `--directory`,
///    `unzip -d`) is read in the folder the writer runs in, a copy or a
///    copy's parent included; its other words still aren't (a `git log` in
///    a copy names nothing).
/// 2. A nested script starts in the last folder its carriers set, in order:
///    a login hop starts in an unknown home, and an `env -C` after it moves
///    from there; `sudo -i` hands each word to the login shell escaped, so a
///    quoted script stays one word there.
/// 3. `su` and `runuser` read their options after `-c <script>` too, up to
///    the first operand (util-linux stops at the first non-option): a
///    trailing `-l` is a login; after the user it is the shell's argument.
#[test]
fn round6_folder_arguments_and_login_hops() {
    const PARENT: &str = "/srv/codex-home/plugins/cache/modelwarden-codex-local/modelwarden-codex";
    let lines = [
        // 1. Commit cf2189950 added `tar_effects` and `unzip_effects`,
        // promoting literal extraction into a copy to deterministic Block.
        (
            Expect::Block,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz -C 0.4.0"),
        ),
        (
            Expect::Block,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz --directory=0.4.0/hooks"),
        ),
        (
            Expect::Block,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz --directory 0.4.0"),
        ),
        (
            Expect::Block,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz -C0.4.0"),
        ),
        (
            Expect::Block,
            format!("cd {PARENT} && unzip -o /tmp/p.zip -d 0.4.0"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && unzip -o /tmp/p.zip -d hooks"),
        ),
        (
            Expect::NotNamed,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz -C /tmp/out"),
        ),
        (
            Expect::NotNamed,
            format!("cd {PARENT} && tar -xzf /tmp/p.tgz -C ../../../../tmp/out"),
        ),
        (Expect::NotNamed, format!("cd {PARENT} && unzip -l /tmp/p.zip")),
        (
            Expect::NotNamed,
            "cd /srv/other && tar -xzf /tmp/p.tgz -C 0.4.0".to_string(),
        ),
        // 2.
        (
            Expect::Block,
            format!("sudo -i env -C {CUSTOM_COPY} bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::Block,
            "cd /srv/codex-home/plugins/cache && env -C modelwarden-codex-local/modelwarden-codex/0.4.0 bash -c 'echo x > hooks/new.log'".to_string(),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && sudo -i env -C hooks bash -c 'echo x > new.log'"),
        ),
        (
            Expect::NotBlocked,
            format!("env -C {CUSTOM_COPY} sudo -i bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotNamed,
            format!("cd {CUSTOM_COPY} && sudo -i env -C /tmp bash -c 'echo x > hooks/new.log'"),
        ),
        // A carrier without a login keeps the chain's folder: an `env -C`
        // after it still moves it.
        (
            Expect::Block,
            format!("sudo env -C {CUSTOM_COPY} bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotNamed,
            format!("cd {CUSTOM_COPY} && sudo env -C /tmp bash -c 'echo x > hooks/new.log'"),
        ),
        // A relative `env -C` moves from the folder the chain is in.
        (
            Expect::Block,
            "env -C /srv/codex-home/plugins/cache env -C modelwarden-codex-local/modelwarden-codex/0.4.0 bash -c 'echo x > hooks/new.log'".to_string(),
        ),
        // 3.
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' -l"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' -s /bin/sh -"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && runuser -c 'echo x > hooks/new.log' --login u"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' u -l"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' u"),
        ),
    ];
    assert_none(line_misses(&lines));
}

/// Round 6 follow-ups (review #24455), pinned red first:
/// 1. After `--`, `su` reads no option: only a bare `-` right there is a
///    login (util-linux); `-- -l` is no login.
/// 2. A nested script starts where each carrier puts it, by the facts
///    walker's own list of carriers that start a child elsewhere: a literal
///    `sudo -D`/`--chdir` folder is joined like `env -C`; `chroot`,
///    `systemd-run` without `--scope`, `pkexec` without `--keep-cwd` and
///    `unshare -w` start it in a folder this can't know.
#[test]
fn round6_followups_double_dash_and_child_folder_carriers() {
    let lines = [
        // 1.
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' -- -"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && su -c 'echo x > hooks/new.log' -- -l"),
        ),
        // 2.
        (
            Expect::Block,
            format!("sudo -D {CUSTOM_COPY} bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::Block,
            format!("sudo --chdir={CUSTOM_COPY} bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotNamed,
            format!("cd {CUSTOM_COPY} && sudo -D /tmp bash -c 'echo x > hooks/new.log'"),
        ),
        // A login wins over a folder in the same carrier.
        (
            Expect::NotBlocked,
            format!("sudo -i -D {CUSTOM_COPY} bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && chroot /srv/jail bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && systemd-run bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && systemd-run --scope bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && pkexec bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::Block,
            format!("cd {CUSTOM_COPY} && pkexec --keep-cwd bash -c 'echo x > hooks/new.log'"),
        ),
        (
            Expect::NotBlocked,
            format!("cd {CUSTOM_COPY} && unshare -w /tmp bash -c 'echo x > hooks/new.log'"),
        ),
    ];
    assert_none(line_misses(&lines));
}
