//! Deterministic seeded property tests for Antinomy #011 parser & normalizer
//! soundness (Bugs #1, #2, #10, #11, #12, #13, #14).
//!
//! Runs in < 2s by default and prints its failing seed and minimal failing case
//! on any invariant violation. Override the seed via `MW_PROP_SEED`.

use mw_core::command_ast::{normalized_command_heads, parse_command};
use mw_core::command_facts::{Completeness, Dialect, analyze};
use mw_core::command_normalizer::CommandNormalizer;

struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        let idx = (self.next_u64() as usize) % slice.len();
        &slice[idx]
    }

    fn range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

fn seed_from_env(default: u64) -> u64 {
    std::env::var("MW_PROP_SEED")
        .ok()
        .and_then(|s| {
            let trimmed = s.trim();
            if let Some(hex) = trimmed.strip_prefix("0x") {
                u64::from_str_radix(hex, 16).ok()
            } else {
                trimmed.parse::<u64>().ok()
            }
        })
        .unwrap_or(default)
}

fn facts_has_program(command: &str, expected: &str) -> (bool, Completeness) {
    let facts = analyze(Dialect::PosixShell, command);
    let found = facts
        .executions
        .iter()
        .any(|exec| exec.program.normalized == expected);
    (found, facts.completeness)
}

fn ast_has_program(command: &str, expected: &str) -> Result<bool, ()> {
    let ast = parse_command(command).map_err(|_| ())?;
    let heads = normalized_command_heads(&ast).map_err(|_| ())?;
    Ok(heads.into_iter().any(|head| head.normalized == expected))
}

fn insert_line_continuation(word: &str, rng: &mut SplitMix64) -> String {
    if word.len() < 2 {
        return word.to_string();
    }
    let split = 1 + rng.range(word.len() - 1);
    format!("{}\\\n{}", &word[..split], &word[split..])
}

#[test]
fn prop_heredoc_continuation_and_ansi_c_soundness() {
    let seed = seed_from_env(0xA011_5EED_0001);
    let mut rng = SplitMix64::new(seed);
    let payloads = ["mwpayload", "rm", "curl", "wget", "evilbin"];
    let delims = ["EOF", "END", "MARKER", "DATA_1"];

    // 1. Bug 1: Heredoc across `)` / `}` / `$(...)` must never hide trailing
    //    commands as `Completeness::Complete` in `command_facts` or `Ok` in `command_ast`.
    for case in 0..80 {
        let payload = *rng.pick(&payloads);
        let delim = *rng.pick(&delims);
        let quoted_delim = match rng.range(3) {
            0 => format!("'{delim}'"),
            1 => format!("\"{delim}\""),
            _ => delim.to_string(),
        };
        let trap_body = *rng.pick(&["echo '", "echo \"", "x=$'", "# '"]);
        let cmd = match case % 4 {
            0 => format!("(cat <<{quoted_delim})\n{trap_body}\n{delim}\n{payload} / #'"),
            1 => format!("{{ cat <<{quoted_delim}; }}\n{trap_body}\n{delim}\n{payload} / #'"),
            2 => format!("echo $(cat <<{quoted_delim})\n{trap_body}\n{delim}\n{payload} / #'"),
            _ => format!("( (cat <<{quoted_delim}) )\n{trap_body}\n{delim}\n{payload} / #'"),
        };

        let (found, completeness) = facts_has_program(&cmd, payload);
        assert!(
            found || completeness != Completeness::Complete,
            "SEED=0x{seed:x} case={case} BUG1 command_facts dropped payload `{payload}` as Complete!\ninput:\n{cmd}"
        );
        if let Ok(ast_found) = ast_has_program(&cmd, payload) {
            assert!(
                ast_found,
                "SEED=0x{seed:x} case={case} BUG1 command_ast returned Ok without `{payload}`!\ninput:\n{cmd}"
            );
        }
    }

    // 2. Bug 2: Unquoted `\\\n` line continuations across shell keywords / reserved words.
    for case in 0..80 {
        let payload = *rng.pick(&payloads);
        let cmd = match case % 5 {
            0 => format!(
                "{} true; {} {payload}; {}",
                insert_line_continuation("if", &mut rng),
                insert_line_continuation("then", &mut rng),
                insert_line_continuation("fi", &mut rng),
            ),
            1 => format!(
                "{} false; {} {payload}; {}",
                insert_line_continuation("while", &mut rng),
                insert_line_continuation("do", &mut rng),
                insert_line_continuation("done", &mut rng),
            ),
            2 => format!(
                "{} x in a; {} {payload}; {}",
                insert_line_continuation("for", &mut rng),
                insert_line_continuation("do", &mut rng),
                insert_line_continuation("done", &mut rng),
            ),
            3 => format!(
                "{} a in a) {payload} ;; {}",
                insert_line_continuation("case", &mut rng),
                insert_line_continuation("esac", &mut rng),
            ),
            _ => format!("{} {payload}", insert_line_continuation("time", &mut rng),),
        };

        let (found, completeness) = facts_has_program(&cmd, payload);
        assert!(
            found || completeness != Completeness::Complete,
            "SEED=0x{seed:x} case={case} BUG2 command_facts dropped payload `{payload}` across line continuation!\ninput:\n{cmd}"
        );
        if let Ok(ast_found) = ast_has_program(&cmd, payload) {
            assert!(
                ast_found,
                "SEED=0x{seed:x} case={case} BUG2 command_ast returned Ok without `{payload}`!\ninput:\n{cmd}"
            );
        }
    }

    // 3. Bug 11: ANSI-C `$'...'` quote escaping, nested `"$(...)"` / `${...:-$'...'}`, and `$'\0'`.
    for case in 0..80 {
        let payload = *rng.pick(&payloads);
        let cmd = match case % 5 {
            0 => format!("echo $'\\'' ; {payload} #'"),
            1 => format!("echo \"$(echo $'\\'')\" ; {payload}"),
            2 => format!("echo \"${{x:-$'\\'';}}\" ; {payload}"),
            3 => format!("echo $'a\\'b\\\"c' ; {payload} # '"),
            _ => format!("(( 1 + $(echo $'\\'' ; {payload}) ))"),
        };

        let (found, completeness) = facts_has_program(&cmd, payload);
        assert!(
            found || completeness != Completeness::Complete,
            "SEED=0x{seed:x} case={case} BUG11 command_facts dropped payload `{payload}` in ANSI-C/nested quotes!\ninput:\n{cmd}"
        );
        if let Ok(ast_found) = ast_has_program(&cmd, payload) {
            assert!(
                ast_found,
                "SEED=0x{seed:x} case={case} BUG11 command_ast returned Ok without `{payload}`!\ninput:\n{cmd}"
            );
        }
    }

    // 3b. Bug 11: `$'\0'` / `$'\x00'` NUL truncation must ALWAYS fail closed.
    for (case, nul_form) in [
        "$'\\0'",
        "$'\\x00'",
        "$'\\000'",
        "$'\\u0000'",
        "$'\\U00000000'",
    ]
    .into_iter()
    .enumerate()
    {
        for cmd in [
            format!("cat /etc/passwd{nul_form}.txt"),
            format!("echo {nul_form} && mwpayload"),
            format!("mwpayload{nul_form}arg"),
        ] {
            let facts = analyze(Dialect::PosixShell, &cmd);
            assert!(
                facts.completeness != Completeness::Complete,
                "SEED=0x{seed:x} case={case} BUG11 NUL form `{nul_form}` stayed Complete!\ninput: {cmd}"
            );
            assert!(
                parse_command(&cmd).is_err(),
                "SEED=0x{seed:x} case={case} BUG11 command_ast accepted NUL form `{nul_form}`!\ninput: {cmd}"
            );
        }
    }

    // 4. Bug 10: Windows/POSIX `wrappers::lookup` (`\` & `.exe`) + `Rule::Env` `-u`/`-C`/`-iS`.
    let env_prefixes = [
        "env",
        "/usr/bin/env",
        "env.exe",
        "ENV.EXE",
        r"C:\Windows\System32\env.exe",
        r"C:\msys64\usr\bin\env.exe",
    ];
    let env_flags = [
        "-iS",
        "-vS",
        "-0S",
        "-u FOO -S",
        "-C /tmp -S",
        "-u FOO -iS",
        "--unset=BAR -S",
    ];
    for case in 0..80 {
        let payload = *rng.pick(&payloads);
        let env_bin = *rng.pick(&env_prefixes);
        let flags = *rng.pick(&env_flags);
        let cmd = format!("'{env_bin}' {flags} '{payload} --flag'");
        let (found, completeness) = facts_has_program(&cmd, payload);
        assert!(
            found || completeness != Completeness::Complete,
            "SEED=0x{seed:x} case={case} BUG10 env wrapper dropped payload `{payload}` as Complete!\ninput: {cmd}"
        );
    }

    // 5. Bug 12: `CommandNormalizer` invariants (`\r`, `${IFS}` + `$IFS`, Cartesian braces, base64 spans).
    let normalizer = CommandNormalizer::new();
    let cr_res = normalizer.normalize("printf $'a\\rb'");
    assert!(
        !cr_res.normalized.contains('\n') && cr_res.normalized.contains("printf"),
        "SEED=0x{seed:x} BUG12 ANSI-C \\r normalization failed: {:?}",
        cr_res.normalized
    );
    let b64_res = normalizer.normalize("echo aWQ= | base64 -d; echo aWQ= | base64 -d");
    assert!(
        b64_res.normalized.matches("id").count() >= 2,
        "SEED=0x{seed:x} BUG12 repeated base64 context spans failed: {:?}",
        b64_res.normalized
    );
    let ifs_res = normalizer.normalize("cat${IFS}/etc/passwd$IFS&&$IFS\"ok\"");
    assert!(
        !ifs_res.normalized.contains("$IFS") && !ifs_res.normalized.contains("${IFS}"),
        "SEED=0x{seed:x} BUG12 mixed ${{IFS}} and $IFS failed to expand: {:?}",
        ifs_res.normalized
    );
    let brace_res = normalizer.normalize("echo pre{a,b}mid{1,2}post");
    for expected in [
        "preamid1post",
        "preamid2post",
        "prebmid1post",
        "prebmid2post",
    ] {
        assert!(
            brace_res.normalized.contains(expected),
            "SEED=0x{seed:x} BUG12 Cartesian brace expansion missing `{expected}` in {:?}",
            brace_res.normalized
        );
    }

    // 6. Bugs 13 & 14: Bounded PowerShell/WindowsCmd script extraction + JS/TS runtimes.
    let ps_facts = analyze(
        Dialect::PowerShell,
        r"& .\scripts\deploy.ps1; pwsh -ExecutionPolicy Bypass -File build.ps1",
    );
    assert!(ps_facts.completeness != Completeness::Complete);
    assert!(
        ps_facts
            .derived
            .script_files_executed
            .iter()
            .any(|s| s.ends_with("deploy.ps1"))
            && ps_facts
                .derived
                .script_files_executed
                .iter()
                .any(|s| s.ends_with("build.ps1")),
        "SEED=0x{seed:x} BUG13 PowerShell script extraction missed scripts: {:?}",
        ps_facts.derived.script_files_executed
    );
    let cmd_facts = analyze(Dialect::WindowsCmd, r"cmd /c setup.bat && python run.py");
    assert!(cmd_facts.completeness != Completeness::Complete);
    assert!(
        cmd_facts
            .derived
            .script_files_executed
            .iter()
            .any(|s| s == "setup.bat")
            && cmd_facts
                .derived
                .script_files_executed
                .iter()
                .any(|s| s == "run.py"),
        "SEED=0x{seed:x} BUG13 WindowsCmd script extraction missed scripts: {:?}",
        cmd_facts.derived.script_files_executed
    );
    for (cmd, script) in [
        ("bun run scripts/task.ts", "scripts/task.ts"),
        ("deno run --allow-read main.ts", "main.ts"),
        ("tsx watch app.ts", "app.ts"),
        ("ts-node --esm index.mts", "index.mts"),
    ] {
        let facts = analyze(Dialect::PosixShell, cmd);
        assert!(
            facts
                .derived
                .script_files_executed
                .iter()
                .any(|s| s == script),
            "SEED=0x{seed:x} BUG14 runtime `{cmd}` missed `{script}`: {:?}",
            facts.derived.script_files_executed
        );
    }
}
