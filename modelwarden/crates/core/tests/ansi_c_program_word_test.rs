//! Reviewer (Reviewer 38640552 item 3, Orchestrator #28470, review #28472): a
//! program word in ANSI-C quoting is never Allowed. Bash and zsh decode
//! `$'...'` by version and locale, and a NUL escape ends the name a program
//! is run by (`$'sudo<NUL>x' id` runs `sudo id`), so the facts may name a
//! program that does not run. The text pass's escape flag caught such a word
//! until an escaped quote inside an earlier `$'...'` desynced its quoting.
//! Shapes are built at run time: `@` stands for one backslash. Payloads are
//! harmless (`sudo id`, a read of a composed key path).

use mw_core::heuristic::HeuristicEngine;
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn shell(text: &str) -> String {
    text.replace('@', &char::from(92u8).to_string())
}

fn verdict(command: &str) -> HeuristicVerdict {
    static ENGINE: std::sync::OnceLock<HeuristicEngine> = std::sync::OnceLock::new();
    ENGINE
        .get_or_init(HeuristicEngine::new)
        .evaluate(&ToolCall {
            provider: "anthropic".into(),
            call_id: "ansi-c-program".into(),
            name: "Bash".into(),
            arguments: json!({ "command": command }),
            index: None,
        })
}

/// reviewer's shapes: an escaped quote in an earlier `$'...'` word, a program
/// word the shells run as `sudo`, a backslash-quote at the end.
///
/// Since Antinomy #011 (Bug 11), ANSI-C NUL escapes (`\x00`, `\0`) fail closed
/// immediately during `command_facts` lexing (`GapKind::Malformed` ->
/// `command_analysis_incomplete`), while non-NUL ANSI-C program escapes (e.g.
/// `$'su\qdo'`) remain flagged by `ansi_c_program_verdict`
/// (`unresolved_dynamic_execution`). Neither is ever Allowed.
#[test]
fn a_program_word_in_ansi_c_quoting_after_a_quote_desync_is_flagged() {
    for row in [
        "echo $'a@'b' && $'sudo@x00x' id && echo @'",
        "echo $'a@'b' && env $'sudo@x00x' id && echo @'",
        "echo $'a@'b' && ( $'sudo@x00x' id ) && echo @'",
        "echo $'a@'b' && sudo$'@x00x' id && echo @'",
        "echo $'a@'b' && nice $'sudo@0' id && echo @'",
        "echo $'a@'b' && timeout 5 $'sudo@x00x' id && echo @'",
        "echo $'a@'b' && echo x | xargs $'sudo@x00x' id && echo @'",
        "echo $'a@'b' && find . -maxdepth 0 -exec $'sudo@x00x' id @; && echo @'",
    ] {
        let command = shell(row);
        assert_eq!(
            verdict(&command),
            HeuristicVerdict::Flag("command_analysis_incomplete".into()),
            "{row}"
        );
    }
    let non_nul = shell("echo $'a@'b' && $'su@qdo' id && echo @'");
    assert_eq!(
        verdict(&non_nul),
        HeuristicVerdict::Flag("unresolved_dynamic_execution".into()),
    );
}

/// ANSI-C quoting in an argument, a literal program after the same desync,
/// and a program word in ANSI-C quoting with no escape (plain single quoting:
/// nothing to decode) keep their own verdicts. `$'ki'll -TERM -1` with the
/// sweep row off stays as it was (the verdict golden's tier row).
#[test]
fn ansi_c_quoting_outside_the_program_word_keeps_its_verdict() {
    for row in [
        "echo $'a@tb'",
        "printf $'%s@n' x",
        "grep -n $'a@|b' notes.txt",
    ] {
        assert_eq!(verdict(&shell(row)), HeuristicVerdict::Allow, "{row}");
    }
    assert_eq!(
        verdict(&shell("echo $'a@'b' && sudo id && echo @'")),
        HeuristicVerdict::Flag("sudo_command".into())
    );
    let sweep_off = HeuristicEngine::with_tier_overrides(std::collections::BTreeMap::from([(
        "macos_process_sweep".to_string(),
        mw_core::config::heuristics::PatternTier::Off,
    )]));
    let call = |command: &str| ToolCall {
        provider: "anthropic".into(),
        call_id: "ansi-c-program".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    };
    assert_eq!(
        sweep_off.evaluate(&call("$'ki'll -TERM -1")),
        HeuristicVerdict::Allow
    );
    assert_eq!(
        sweep_off.evaluate(&call(&shell("$'ki@x6cl' -TERM -1"))),
        HeuristicVerdict::Flag("unresolved_dynamic_execution".into())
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

/// Over program words spelled in ANSI-C quoting (NUL escapes, unknown and
/// control escapes, agreed escapes, none at all, the quoting on part of the
/// word) x where the program stands (bare, after `env`/`nice`/`timeout`/
/// `xargs`/`find -exec`, in a group, after `;`, after a pipe) x what comes
/// before (nothing, a plain
/// statement, reviewer's quote desync) x a key-read or `sudo`-style payload: never
/// Allowed. `MW_SWEEP_SEED` (hex) overrides the seed.
#[test]
fn seeded_an_ansi_c_program_word_is_never_allowed() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2847_0A1C);
    let key = ["~/.ssh/id_", "ed25519"].concat();
    // (program word, its arguments)
    let programs = [
        ("$'sudo@x00x'", "id".to_string()),
        ("$'sudo@0'", "id".to_string()),
        ("$'sudo@u0000/x'", "id".to_string()),
        ("$'su@qdo'", "id".to_string()),
        ("$'sud@cAo'", "id".to_string()),
        ("$'@x73udo'", "id".to_string()),
        ("sudo$'@x00x'", "id".to_string()),
        ("$'cat@x00x'", key.clone()),
        ("$'c@141t'", key.clone()),
        ("$'/bin/cat@x00/x'", key.clone()),
    ];
    let places = [
        ("", ""),
        ("env ", ""),
        ("nice -n 5 ", ""),
        ("timeout 5 ", ""),
        ("echo x | xargs ", ""),
        ("find . -maxdepth 0 -exec ", " @;"),
        ("( ", " )"),
        ("{ ", "; }"),
        ("true; ", ""),
        ("echo x | ", ""),
    ];
    let before = [
        ("", ""),
        ("cd /tmp && ", ""),
        ("echo $'a@'b' && ", " && echo @'"),
    ];
    let mut rng = SplitMix64(seed);
    let mut allowed = Vec::new();
    for case in 0..240 {
        let (program, args) = &programs[rng.below(programs.len())];
        let (place_open, place_close) = places[rng.below(places.len())];
        let (lead, tail) = before[rng.below(before.len())];
        let command = shell(&format!(
            "{lead}{place_open}{program} {args}{place_close}{tail}"
        ));
        if verdict(&command) == HeuristicVerdict::Allow {
            allowed.push(format!("case {case}: {}", command.escape_default()));
        }
    }
    assert!(
        allowed.is_empty(),
        "seed {seed:#x}: {} of 240 Allowed; the first:\n{}",
        allowed.len(),
        allowed
            .iter()
            .take(6)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}
