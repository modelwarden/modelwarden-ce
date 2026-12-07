//! Robustness and resource bounds of command facts (shared-command-parser
//! T3.6). Inputs are generated from a fixed-seed xorshift over shell
//! metacharacters, keywords and the harmless marker, plus a crafted set of
//! extremes. `analyze` must never panic, every span must stay in bounds, and
//! the work must stay within `k·len + c`.
//!
//! The bound: one analysis shares one budget of `WORK_BASE + WORK_PER_BYTE ·
//! min(len, MAX_INPUT_BYTES)` units, and the charge that crosses it is at
//! most one scanned region, which is never longer than one input
//! (`MAX_INPUT_BYTES`). So `k = WORK_PER_BYTE` and `c = WORK_BASE +
//! MAX_INPUT_BYTES`, exactly `cache::work_bound`.

use mw_core::command_facts::cache::work_bound;
use mw_core::command_facts::syntax::{MAX_INPUT_BYTES, WORK_BASE, WORK_PER_BYTE};
use mw_core::command_facts::{
    CommandFacts, Completeness, CompoundKind, Dialect, ExecContext, GapKind, analyze,
};

const GENERATED: usize = 20_000;

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, bound: usize) -> usize {
        (self.next() % bound as u64) as usize
    }
}

/// Shell-biased pieces: operators, quotes, substitutions, keywords,
/// wrappers and the marker.
const PIECES: &[&str] = &[
    " ",
    " ",
    " ",
    "\n",
    ";",
    "|",
    "&",
    "&&",
    "||",
    "(",
    ")",
    "{ ",
    " }",
    "$(",
    "`",
    "'",
    "\"",
    "\\",
    "<<",
    "<<-",
    "<<<",
    "EOF",
    "\nEOF\n",
    "if ",
    "then ",
    "elif ",
    "else ",
    "fi",
    "for ",
    "while ",
    "until ",
    "do ",
    "done",
    "case ",
    " in ",
    "esac",
    ";;",
    ";&",
    "select ",
    "function ",
    "coproc ",
    "() ",
    "[[ ",
    " ]]",
    "(( ",
    " ))",
    "$((",
    "${",
    "}",
    "<(",
    ">(",
    ">",
    "<",
    "=",
    "#",
    "*",
    "mwmarkercmd",
    "mwmarkertwo",
    "echo",
    "sudo ",
    "env ",
    "xargs ",
    "find . -exec ",
    " \\;",
    "bash -c ",
    "sh ",
    "eval ",
    "trap ",
    "watch ",
    "timeout 5 ",
    "$MWX",
    "\"$1\"",
    "x",
    "-c",
    "\r\n",
    "\t",
    "\u{0}",
    // ANSI-C quoting and multi-byte characters (Wave F F2 B1).
    "$'",
    "\\c",
    "\u{e9}",
    "\u{2603}",
];

fn generated_input(rng: &mut XorShift) -> String {
    let pieces = 1 + rng.below(40);
    (0..pieces)
        .map(|_| PIECES[rng.below(PIECES.len())])
        .collect()
}

/// Every bound the facts must respect for `text`.
fn check(label: &str, text: &str, facts: &CommandFacts) -> Vec<String> {
    let mut problems = Vec::new();
    if facts.work_units > work_bound(text.len()) {
        problems.push(format!(
            "{label}: work {} over the bound {}",
            facts.work_units,
            work_bound(text.len())
        ));
    }
    for execution in &facts.executions {
        if let Some(span) = execution.root_span
            && (span.start > span.end || span.end > text.len())
        {
            problems.push(format!("{label}: execution root span out of bounds"));
        }
        if execution.context.first() != Some(&ExecContext::TopLevel) {
            problems.push(format!("{label}: context does not start at TopLevel"));
        }
    }
    if let Completeness::Partial(gaps) = &facts.completeness {
        if gaps.is_empty() {
            problems.push(format!("{label}: Partial with no gap"));
        }
        for gap in gaps {
            if let Some(span) = gap.span
                && (span.start > span.end || span.end > gap.at_text.len())
            {
                problems.push(format!("{label}: gap span out of bounds"));
            }
        }
    }
    problems
}

fn has_gap(facts: &CommandFacts, kind: GapKind) -> bool {
    matches!(&facts.completeness, Completeness::Partial(gaps) if gaps.iter().any(|gap| gap.kind == kind))
}

fn has_marker(facts: &CommandFacts, context: &[ExecContext]) -> bool {
    facts.executions.iter().any(|execution| {
        execution.program.normalized == "mwmarkercmd" && execution.context == context
    })
}

#[test]
fn generated_inputs_never_panic_and_stay_within_bounds() {
    let mut problems = Vec::new();
    for seed in [0x2545_f491_4f6c_dd1d_u64, 0x9e37_79b9_7f4a_7c15] {
        let mut rng = XorShift(seed);
        for index in 0..GENERATED / 2 {
            let input = generated_input(&mut rng);
            let facts = analyze(Dialect::PosixShell, &input);
            problems.extend(check(
                &format!("seed {seed:x} input {index}"),
                &input,
                &facts,
            ));
        }
    }
    println!("generated={GENERATED} problems={}", problems.len());
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// A crafted input: label, text and what must hold beyond the bounds.
type Crafted = (&'static str, String, fn(&CommandFacts) -> bool);

/// The crafted extremes.
fn crafted() -> Vec<Crafted> {
    let nested = |depth: usize| {
        format!(
            "echo {}mwmarkercmd{}",
            "$(".repeat(depth),
            ")".repeat(depth)
        )
    };
    let padded_compound = format!(
        "echo{}; if true; then mwmarkercmd --go; fi",
        " mw".repeat(2_000)
    );
    let fill = "echo mw-a; ".repeat(MAX_INPUT_BYTES / 11);
    let wrapper_chain = format!("{}mwmarkercmd", "nice ".repeat(MAX_INPUT_BYTES / 5 - 4));
    let exec_chain = format!("find . -exec {}mwmarkercmd {{}} \\;", "nice ".repeat(4_000));
    let unclosed = format!("cat <<EOF\n{}\nEOF", "${ ".repeat(MAX_INPUT_BYTES / 4));
    vec![
        (
            // Wave F (final blind review): every failed `${` close search is
            // charged, so a body of unclosed openers exhausts the budget
            // instead of costing quadratic time.
            "a heredoc body of unclosed parameter openers",
            unclosed,
            |facts| has_gap(facts, GapKind::Budget),
        ),
        (
            // Wave F (F2 re-check): a long wrapper chain is capped, so the
            // reported hops and their argv stay linear in the input.
            "a 64 KiB wrapper chain",
            wrapper_chain,
            |facts| {
                let executions = facts.executions.len();
                executions <= 13_200
                    && facts.executions.iter().map(|e| e.argv.len()).sum::<usize>() <= 33 * 13_200
                    && facts.executions.iter().map(|e| e.via.len()).sum::<usize>() <= 32 * executions
                    && facts.executions.iter().map(|e| e.context.len()).sum::<usize>()
                        <= 40 * executions
                    && has_gap(facts, GapKind::Budget)
                    // The program at the end of the chain is still found.
                    && has_marker(facts, &[ExecContext::TopLevel])
            },
        ),
        (
            "a long wrapper chain inside find -exec",
            exec_chain,
            |facts| {
                facts.executions.len() <= 4_100
                    && facts.executions.iter().map(|e| e.argv.len()).sum::<usize>() <= 33 * 4_100
                    && has_gap(facts, GapKind::Budget)
                    && facts
                        .executions
                        .iter()
                        .any(|e| e.program.normalized == "mwmarkercmd")
            },
        ),
        (
            // Wave F (F2 re-check): `\c` before the closing quote or a
            // backslash is literal; the quote ends the word.
            "ansi-c control escape before the closing quote",
            "echo $'\\c' ; mwmarkercmd --go # '".to_string(),
            |facts| has_marker(facts, &[ExecContext::TopLevel]),
        ),
        (
            "ansi-c control escape before a backslash",
            "echo $'\\c\\\\' ; mwmarkercmd --go # '".to_string(),
            |facts| has_marker(facts, &[ExecContext::TopLevel]),
        ),
        (
            // Wave F F2 B1: `\c` before a multi-byte character.
            "ansi-c control escape before a multi-byte character",
            "echo $'\\c\u{e9}\\c\u{2603}'; mwmarkercmd --go".to_string(),
            |facts| has_marker(facts, &[ExecContext::TopLevel]),
        ),
        (
            "exactly 64 KiB",
            format!("mwmarkercmd --go; {}", &fill[..MAX_INPUT_BYTES - 18]),
            |facts| has_marker(facts, &[ExecContext::TopLevel]),
        ),
        (
            "64 KiB + 1",
            format!("mwmarkercmd --go; {}", &fill[..MAX_INPUT_BYTES - 17]),
            |facts| has_marker(facts, &[ExecContext::TopLevel]) && has_gap(facts, GapKind::Budget),
        ),
        ("depth 17", nested(17), |facts| {
            has_gap(facts, GapKind::Budget)
        }),
        ("10k nested substitutions", nested(10_000), |facts| {
            has_gap(facts, GapKind::Budget)
        }),
        (
            "64 KiB of nested substitutions",
            "$(".repeat(MAX_INPUT_BYTES / 2),
            |facts| has_gap(facts, GapKind::Budget),
        ),
        (
            "unterminated quote",
            "mwmarkercmd; echo 'mw".to_string(),
            |facts| {
                has_gap(facts, GapKind::Malformed) && has_marker(facts, &[ExecContext::TopLevel])
            },
        ),
        (
            "unterminated case",
            "case x in x) mwmarkercmd;;".to_string(),
            |facts| has_gap(facts, GapKind::Malformed),
        ),
        (
            "unterminated if",
            "if true; then mwmarkercmd; ".to_string(),
            |facts| has_gap(facts, GapKind::Malformed),
        ),
        (
            "unterminated heredoc",
            "bash <<EOF\nmwmarkercmd\n".to_string(),
            |facts| has_gap(facts, GapKind::Malformed),
        ),
        (
            "NUL",
            "mwmarkertwo\u{0}x; mwmarkercmd".to_string(),
            |facts| {
                has_gap(facts, GapKind::Malformed) && has_marker(facts, &[ExecContext::TopLevel])
            },
        ),
        (
            "CRLF",
            "echo mw-a\r\nmwmarkercmd --go\r\n".to_string(),
            |facts| has_marker(facts, &[ExecContext::TopLevel]),
        ),
        (
            "1,000 heredocs",
            "cat <<E\nmw\nE\n".repeat(1_000),
            |facts| facts.executions.len() == 1_000 && facts.completeness == Completeness::Complete,
        ),
        (
            "long word",
            format!("echo {}", "w".repeat(60_000)),
            |facts| facts.executions.len() == 1,
        ),
        (
            "strip-tabs heredoc",
            "bash <<-EOF\n\tmwmarkercmd --go\n\tEOF\n".to_string(),
            |facts| has_marker(facts, &[ExecContext::TopLevel, ExecContext::HeredocScript]),
        ),
        (
            "2,000-token padding before a compound",
            padded_compound,
            |facts| {
                has_marker(
                    facts,
                    &[
                        ExecContext::TopLevel,
                        ExecContext::CompoundBody(CompoundKind::If),
                    ],
                )
            },
        ),
    ]
}

#[test]
fn crafted_extremes_stay_within_bounds() {
    let mut problems = Vec::new();
    for (label, input, holds) in crafted() {
        let facts = analyze(Dialect::PosixShell, &input);
        problems.extend(check(label, &input, &facts));
        if !holds(&facts) {
            problems.push(format!("{label}: expectation failed"));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

#[test]
fn the_work_bound_is_linear_in_the_input() {
    assert_eq!(
        work_bound(1_000),
        WORK_BASE + WORK_PER_BYTE * 1_000 + MAX_INPUT_BYTES as u64
    );
    assert_eq!(
        work_bound(10 * MAX_INPUT_BYTES),
        work_bound(MAX_INPUT_BYTES)
    );
}

/// Wave F (F2 B2): the executions of one pipeline share its text and the
/// gaps of one text share it, so retained text stays linear in the input.
#[test]
fn retained_text_is_linear_in_the_input() {
    let pipeline = format!("{}mwtool", "mwtool --mw-a | ".repeat(1_500));
    let gaps = "timeout --mwbogus 5 mwtool; ".repeat(800);
    let input = format!("{pipeline}\n{gaps}");
    assert!(input.len() <= MAX_INPUT_BYTES);
    let facts = analyze(Dialect::PosixShell, &input);
    let gap_list = match &facts.completeness {
        Completeness::Partial(gaps) => gaps.clone(),
        Completeness::Complete => Vec::new(),
    };
    assert!(facts.executions.len() > 1_000 && gap_list.len() > 500);
    let mut seen = std::collections::HashSet::new();
    let mut retained = 0usize;
    let texts = facts
        .executions
        .iter()
        .map(|execution| &execution.scope_text)
        .chain(gap_list.iter().map(|gap| &gap.at_text));
    for text in texts {
        if seen.insert(std::sync::Arc::as_ptr(text) as *const u8 as usize) {
            retained += text.len();
        }
    }
    assert!(
        retained <= 4 * input.len(),
        "retained {retained} bytes for a {}-byte input",
        input.len()
    );
}

/// Timing report: p50/p99 of `analyze` over the generated and crafted
/// inputs, in milliseconds. Report only; not a gate.
#[test]
#[ignore = "report: writes MW_FACTS_TIMING_OUT"]
fn facts_timing_report() {
    let out = std::env::var("MW_FACTS_TIMING_OUT").expect("MW_FACTS_TIMING_OUT");
    let mut inputs: Vec<String> = Vec::new();
    let mut rng = XorShift(0x2545_f491_4f6c_dd1d);
    for _ in 0..GENERATED / 4 {
        inputs.push(generated_input(&mut rng));
    }
    inputs.extend(crafted().into_iter().map(|(_, input, _)| input));
    let mut timings: Vec<f64> = inputs
        .iter()
        .map(|input| {
            let start = std::time::Instant::now();
            let facts = analyze(Dialect::PosixShell, input);
            std::hint::black_box(facts);
            start.elapsed().as_secs_f64() * 1_000.0
        })
        .collect();
    timings.sort_by(f64::total_cmp);
    let at = |quantile: f64| timings[((timings.len() - 1) as f64 * quantile) as usize];
    let report = serde_json::json!({
        "inputs": timings.len(),
        "p50_ms": at(0.50),
        "p99_ms": at(0.99),
        "max_ms": timings.last().copied().unwrap_or_default(),
    });
    std::fs::write(&out, format!("{report:#}\n")).expect("timing report written");
    println!("{report}");
}
