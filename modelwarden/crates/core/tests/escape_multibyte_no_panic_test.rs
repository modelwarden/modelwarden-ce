//! Reviewer, after review #28217 (the live secret-mask panic of 2026-12-05): a
//! fixed 2-byte escape step can land inside a multibyte character, and a later
//! `&str` slice then panics. Core has many fixed escape steps (after a
//! backslash, `\x`, `$'`, a PowerShell backquote, ...). This sweep feeds every
//! escape introducer followed by 2- to 4-byte characters, in every quoting
//! context and at the end of the input, through the entry points that see a
//! tool call: `HeuristicEngine::evaluate` on shell, file and unknown tools, and
//! the redaction and judge masks. Nothing may panic.
//!
//! Every multibyte character is built at run time (`char::from_u32`), the
//! default panic hook is silenced while a case runs, and failures print
//! escaped text: neither this source nor a failing run's output holds an input
//! that could crash a live checker reading it.

use std::sync::Mutex;

use mw_core::config::dlp::DlpConfig;
use mw_core::dlp::DlpEngine;
use mw_core::heuristic::HeuristicEngine;
use mw_core::judge_mask::mask_judged_text;
use mw_core::redaction::{redact_json, redact_text, redact_text_with_keys};
use mw_core::types::ToolCall;
use serde_json::{Value, json};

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

/// 2 bytes (e acute), 3 (a CJK ideograph, the euro sign, a bidi override, the
/// replacement character) and 4 (an emoji).
const CODE_POINTS: [u32; 6] = [0xE9, 0x4E2D, 0x20AC, 0x202E, 0xFFFD, 0x1F600];

/// What starts an escape in some reader: a backslash (1 to 3), the hex,
/// Unicode, octal, control and named escapes, an escaped quote, ANSI-C
/// quoting, PowerShell's backquote, cmd's caret, and percent-encoding.
const INTRODUCERS: [&str; 16] = [
    "\\", "\\\\", "\\\\\\", "\\x", "\\x4", "\\u", "\\u{", "\\U", "\\0", "\\c", "\\N{", "\\\"",
    "$'\\", "`", "^", "%",
];

/// Where the escape lands: each `@@` is filled.
const CONTEXTS: [&str; 30] = [
    "echo @@",
    "echo \"@@\"",
    "echo \"@@",
    "echo '@@'",
    "echo $'@@'",
    "echo $'@@",
    "echo $(printf '%s' @@)",
    "echo `echo @@`",
    "cat <<EOF\n@@\nEOF",
    "cat <<'EOF'\n@@\nEOF",
    "cat <<-EOF\n\t@@\n\tEOF",
    "python3 -c \"print('@@')\"",
    "node -e \"console.log('@@')\"",
    "API_KEY=@@ curl -H \"Authorization: Bearer @@\" https://example.test/v1",
    "echo '{\"password\": [\"@@\"]}'",
    "echo \"{\\\"api_keys\\\":[@@]}\"",
    "printf '{\\\"secret\\\": {\\\"k\\\": @@}}'",
    "pwsh -Command \"Write-Host @@\"",
    "cmd /c echo @@",
    "sed -e 's/@@/x/g' notes.txt",
    "grep -E '@@' notes.txt",
    "printf '@@'",
    "echo a @@\\\n b",
    "case @@ in *) : ;; esac",
    "X=@@; echo \"${X//@@/y}\"",
    "echo ${X:-@@}",
    "awk '{ print \"@@\" }' notes.txt",
    "perl -e 'print \"@@\"'",
    "git commit -m \"@@\"",
    "@@",
];

/// The default hook would print a panic's message, which can quote the raw
/// input: silence it while cases run, one test at a time.
static HOOK: Mutex<()> = Mutex::new(());

fn quietly<T>(run: impl FnOnce() -> T) -> T {
    let _one = HOOK.lock().unwrap_or_else(|error| error.into_inner());
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let value = run();
    std::panic::set_hook(previous);
    value
}

/// `Err` names the entry point and the input, both escaped.
fn no_panic(label: &str, text: &str, run: impl FnOnce()) -> Result<(), String> {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)).map_err(|payload| {
        let message = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        format!(
            "{label} panicked on {}: {}",
            text.escape_default(),
            message.escape_default()
        )
    })
}

fn wide(code: u32) -> char {
    char::from_u32(code).expect("a char")
}

fn fill(context: &str, piece: &str) -> String {
    context.replace("@@", piece)
}

fn tool(name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "escape-multibyte-sweep".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

/// The tool shapes a text reaches: a shell command, a file write and edit,
/// a path, and a tool ModelWarden does not know.
fn calls(text: &str) -> [ToolCall; 5] {
    [
        tool("Bash", json!({ "command": text })),
        tool(
            "Write",
            json!({ "file_path": "/w/project/notes.py", "content": text }),
        ),
        tool(
            "Edit",
            json!({ "file_path": "/w/project/run.sh", "old_string": "x", "new_string": text }),
        ),
        tool("Read", json!({ "file_path": format!("/w/project/{text}") })),
        tool("mcp__srv__run", json!({ "script": text })),
    ]
}

fn masks(text: &str, keys: &[String], dlp: &DlpEngine) -> Result<(), String> {
    no_panic("redact_text", text, || {
        redact_text(text);
    })?;
    no_panic("redact_text_with_keys", text, || {
        redact_text_with_keys(text, keys);
    })?;
    no_panic("redact_json", text, || {
        redact_json(&Value::String(text.to_string()), keys);
    })?;
    no_panic("mask_judged_text", text, || {
        mask_judged_text(text, keys, dlp);
    })
}

/// Every context x introducer pair, through the masks and as a shell command
/// through the heuristics. By default each pair takes one character width,
/// `(context + introducer) % 6`, and one form, `(context / 6) % 2` (as filled,
/// or with the escape again at the very end): every width meets every context
/// and every introducer, and every introducer x width meets both forms. 480
/// inputs, under 2 s. `MW_SWEEP_FULL=1` runs every pair x width x form (5760).
/// Red on the old 2-byte container step either way.
#[test]
fn every_escape_before_a_multibyte_character_is_read_without_a_panic() {
    let engine = HeuristicEngine::new();
    let dlp = DlpEngine::from_config(&DlpConfig::default());
    let keys = vec!["mwfakeKEY0123456789abcdef".to_string()];
    let full = std::env::var("MW_SWEEP_FULL").is_ok_and(|value| value == "1");
    let (failures, checked) = quietly(|| {
        let mut failures = Vec::new();
        let mut checked = 0;
        for (context_index, context) in CONTEXTS.iter().enumerate() {
            for (introducer_index, introducer) in INTRODUCERS.iter().enumerate() {
                for (code_index, code) in CODE_POINTS.iter().enumerate() {
                    let piece = format!("{introducer}{}", wide(*code));
                    let whole = fill(context, &piece);
                    let at_end = format!("{}{introducer}{}", whole, wide(*code));
                    let forms = if full {
                        vec![whole, at_end]
                    } else if code_index != (context_index + introducer_index) % CODE_POINTS.len() {
                        continue;
                    } else if (context_index / CODE_POINTS.len()).is_multiple_of(2) {
                        vec![whole]
                    } else {
                        vec![at_end]
                    };
                    for text in forms {
                        checked += 1;
                        let shell = tool("Bash", json!({ "command": text }));
                        let outcome = masks(&text, &keys, &dlp).and_then(|()| {
                            no_panic("evaluate(Bash)", &text, || {
                                engine.evaluate(&shell);
                            })
                        });
                        if let Err(failure) = outcome {
                            failures.push(failure);
                        }
                    }
                }
            }
        }
        (failures, checked)
    });
    assert!(
        failures.is_empty(),
        "{} of {checked} cases panicked; the first:\n{}",
        failures.len(),
        failures
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// Seeded: several escapes in one text, cut at any character boundary, through
/// every tool shape. `MW_SWEEP_SEED` (hex) and `MW_SWEEP_CASES` override.
#[test]
fn seeded_escapes_and_multibyte_text_in_every_tool_shape_never_panic() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2821_7E5C);
    let cases = std::env::var("MW_SWEEP_CASES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300_usize);
    let engine = HeuristicEngine::new();
    let mut rng = SplitMix64(seed);
    let failure = quietly(|| {
        for case in 0..cases {
            let context = CONTEXTS[rng.below(CONTEXTS.len())];
            let mut text = String::new();
            for (index, part) in context.split("@@").enumerate() {
                if index > 0 {
                    for _ in 0..1 + rng.below(3) {
                        text.push_str(INTRODUCERS[rng.below(INTRODUCERS.len())]);
                        text.push(wide(CODE_POINTS[rng.below(CODE_POINTS.len())]));
                        if rng.below(2) == 0 {
                            text.push('a');
                        }
                    }
                }
                text.push_str(part);
            }
            if rng.below(3) == 0 {
                let cuts: Vec<usize> = (0..=text.len())
                    .filter(|at| text.is_char_boundary(*at))
                    .collect();
                text.truncate(cuts[rng.below(cuts.len())]);
            }
            for call in calls(&text) {
                let label = format!("seed {seed:#x} case {case}: evaluate({})", call.name);
                if let Err(failure) = no_panic(&label, &text, || {
                    engine.evaluate(&call);
                }) {
                    return Some(failure);
                }
            }
        }
        None
    });
    assert!(failure.is_none(), "{}", failure.unwrap_or_default());
}
