//! review #28417 (probed, systemd 259: `.internal/evidence/
//! worker-systemd-run-20261206/`): systemd-run expands `${NAME}` anywhere in
//! its command's words, and a whole-word `$NAME` (split on spaces), from the
//! environment it was given, before the command sees them, in a scope and a
//! service alike, unless `--expand-environment=no`. So a single-quoted
//! `bash -c 'echo ${V}'` under it runs V's value as code, as a double-quoted
//! `bash -c "echo ${V}"` does in a shell. Core read the quoted word as text
//! and Allowed it. A bare `$NAME` inside a larger word is left alone.

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn verdict(command: &str) -> HeuristicVerdict {
    static ENGINE: std::sync::OnceLock<HeuristicEngine> = std::sync::OnceLock::new();
    ENGINE
        .get_or_init(HeuristicEngine::new)
        .evaluate(&ToolCall {
            provider: "anthropic".into(),
            call_id: "expansion".into(),
            name: "bash".into(),
            arguments: json!({ "command": command }),
            index: Some(0),
        })
}

/// Allow < Flag < Block.
fn rank(verdict: &HeuristicVerdict) -> u8 {
    match verdict {
        HeuristicVerdict::Allow => 0,
        HeuristicVerdict::Flag(_) => 1,
        HeuristicVerdict::Block(_) => 2,
    }
}

#[test]
fn a_word_systemd_run_expands_is_read_as_one_the_shell_expands() {
    for command in [
        "systemd-run --user --scope bash -c 'echo ${V}'",
        "systemd-run --user --scope sh -c '${V}'",
        "systemd-run --user bash -c '${V}'",
        "systemd-run --scope --quiet -p MemoryMax=4G bash -c 'echo ${V}'",
        "systemd-run --scope env A=1 bash -c '${V}'",
        "systemd-run --scope timeout 5 bash -c 'echo a${V}b'",
        "timeout 5 systemd-run --scope bash -c 'echo ${V}'",
        "systemd-run --scope -- bash -c 'echo ${V}'",
        "systemd-run --scope '${P}' x",
        "systemd-run --scope '$P' x",
        // The command `find -exec` runs, and an `env -S` splice, are resolved
        // in their own continuation; systemd-run rewrites there too.
        r#"find . -name x -exec systemd-run --scope sh -c '${V}' \;"#,
        r#"find . -name x -execdir systemd-run --scope sh -c '${V}' {} +"#,
        r#"find . -exec systemd-run --scope '${P}' {} \;"#,
        r#"find . -exec true \; -exec systemd-run --scope sh -c '${V}' \;"#,
        // Reviewer 0a6e764d (Orchestrator #28438), as written, and `-ok`/`-okdir`.
        r#"find /tmp -maxdepth 0 -exec systemd-run --scope bash -c 'echo ${V}' \;"#,
        r#"find /tmp -maxdepth 0 -exec systemd-run --scope '${P}' x \;"#,
        r#"find /tmp -maxdepth 0 -exec systemd-run --scope '$P' x \;"#,
        r#"find . -ok systemd-run --scope sh -c '${V}' \;"#,
        r#"find . -okdir systemd-run --scope sh -c '${V}' \;"#,
        "env -S 'systemd-run --scope' sh -c '${V}'",
        r#"systemd-run --scope find . -exec sh -c '${V}' \;"#,
    ] {
        assert_ne!(verdict(command), HeuristicVerdict::Allow, "{command}");
    }
}

/// What systemd-run leaves alone keeps the inner command's verdict.
#[test]
fn a_word_systemd_run_leaves_alone_keeps_its_verdict() {
    for (command, inner) in [
        ("systemd-run --scope bash -c 'echo $V'", "bash -c 'echo $V'"),
        (
            "systemd-run --scope bash -c 'echo x$V'",
            "bash -c 'echo x$V'",
        ),
        ("systemd-run --scope bash -c 'echo hi'", "bash -c 'echo hi'"),
        (
            r#"find . -exec systemd-run --scope sh -c 'echo hi' \;"#,
            r#"find . -exec sh -c 'echo hi' \;"#,
        ),
        (
            "env -S 'systemd-run --scope' sh -c 'echo $V'",
            "systemd-run --scope sh -c 'echo $V'",
        ),
        (
            "systemd-run --user --scope -q python3 /w/x.py",
            "python3 /w/x.py",
        ),
    ] {
        assert_eq!(verdict(command), verdict(inner), "{command}");
    }
    assert_eq!(
        verdict("systemd-run --scope bash -c 'echo hi'"),
        HeuristicVerdict::Allow
    );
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

/// Over option lists x inner commands x an earlier statement x what runs
/// systemd-run (directly, `find -exec`/`-execdir`, `nice`, `xargs`): a command
/// whose single-quoted word systemd-run expands is never Allowed and never
/// weaker than the same command with that word double-quoted in a shell
/// (where the shell splices the value in); one with no `$` keeps the inner
/// command's own verdict. `MW_SWEEP_SEED` (hex) overrides the seed.
#[test]
fn seeded_systemd_run_expansion_is_never_weaker_than_the_shell_doing_it() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2841_7E9A);
    let options = [
        "",
        "--scope",
        "--user --scope",
        "--scope -q -p MemoryMax=4G",
        "--user",
        "--scope -E LANG=C",
        "--user --scope --",
    ];
    let expanding = [
        "bash -c 'echo ${V}'",
        "sh -c '${V}'",
        "bash -c '${V}; true'",
        "zsh -c 'print -- ${V}'",
        "dash -c 'x=${V}'",
        "'${P}' a b",
        "'$P' a b",
        "env A=1 bash -c 'echo ${V}'",
        "timeout 5 sh -c '${V}'",
        "nice bash -c 'echo a${V}b'",
    ];
    let plain = [
        "bash -c 'echo hi'",
        "sh -c 'ls -la'",
        "python3 /w/x.py",
        "bash -c 'echo $V'",
        "env A=1 bash -c 'true'",
        "timeout 5 node /w/x.mjs",
    ];
    let before = ["", "cd /tmp && ", "true; ", "x=1; "];
    // What runs systemd-run: directly, or as another program's command.
    let outer = [
        ("", ""),
        ("", ""),
        ("find . -name x -exec ", r#" \;"#),
        ("find . -execdir ", " {} +"),
        ("nice ", ""),
        ("ls | xargs ", ""),
    ];
    let mut rng = SplitMix64(seed);
    let mut expanded = 0;
    for case in 0..240 {
        let opts = options[rng.below(options.len())];
        let lead = before[rng.below(before.len())];
        let (prefix, suffix) = outer[rng.below(outer.len())];
        if rng.below(2) == 0 {
            let inner = expanding[rng.below(expanding.len())];
            expanded += 1;
            let command = format!("{lead}{prefix}systemd-run {opts} {inner}{suffix}");
            let shell = format!("{lead}{prefix}{}{suffix}", inner.replace('\'', "\""));
            let (got, want) = (verdict(&command), verdict(&shell));
            assert!(
                got != HeuristicVerdict::Allow && rank(&got) >= rank(&want),
                "seed {seed:#x} case {case}: {command} is {got:?}; {shell} is {want:?}"
            );
        } else {
            let inner = plain[rng.below(plain.len())];
            let command = format!("{lead}{prefix}systemd-run {opts} {inner}{suffix}");
            let alone = format!("{lead}{prefix}{inner}{suffix}");
            assert_eq!(
                verdict(&command),
                verdict(&alone),
                "seed {seed:#x} case {case}: {command}"
            );
        }
    }
    assert!(
        expanded > 90,
        "seed {seed:#x}: only {expanded} expanding cases"
    );
}
