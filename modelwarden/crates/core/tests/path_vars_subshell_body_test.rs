//! Reviewer (Orchestrator #26775): F5 resolves `$NAME/…` through the path
//! variables the outermost list assigned (`RD=/abs`). Inside a body that runs
//! in a subshell (`( … )`, `$( … )`, backticks, `<( … )`, `>( … )`, a
//! substitution in an unquoted here-document's body) the
//! body's own assignments went unseen, so after `RD=-f` or `IFS=d` there the
//! word still resolved to the parent's value: a value the variable no longer
//! holds. A brace body already forgot what it may set; a subshell body now
//! does the same while it runs, and still lends the parent nothing after it.
//! Commands are inert strings, never executed.

use mw_core::command_facts::{Dialect, analyze};

const OUTER: &str = "/var/tmp/x/rd/f";

/// The value F5 gave the first operand of the `cat` the command runs.
fn cat_operand(command: &str) -> Option<String> {
    let facts = analyze(Dialect::PosixShell, command);
    let cats: Vec<_> = facts
        .executions
        .iter()
        .filter(|execution| execution.program.normalized == "cat")
        .collect();
    assert_eq!(cats.len(), 1, "one cat in {command:?}");
    cats[0].argv_resolved.first().cloned().flatten()
}

/// `{B}` is the body; each runs it in a subshell.
const WRAPPERS: &[&str] = &[
    "( {B} )",
    "echo $({B})",
    "echo \"$({B})\"",
    "echo `{B}`",
    "diff <({B}) /dev/null",
    "tee >({B}) < /dev/null",
    "{ ( {B} ); }",
    "( ( {B} ) )",
    "echo $(echo $({B}))",
    // Reviewer (#26827): a substitution in an unquoted here-document's body.
    "tee /dev/null <<EOF\n$({B})\nEOF",
    "tee /dev/null <<EOF\nx `{B}` y\nEOF",
];

/// Statements that change `RD`, or how an unquoted `$RD/…` splits.
const SETTERS: &[&str] = &[
    "RD=-f",
    "RD=/var/tmp/other",
    "IFS=d",
    "read RD < /var/tmp/x/v",
    "declare RD=-f",
    "export RD=-f",
    "printf -v RD -- -f",
    "unset RD",
    "eval RD=-f",
    ". /var/tmp/x/env.sh",
    // A loop forgets only its own name (the brace rule's names-only arm).
    "for RD in -f; do true; done",
];

/// Statements that set nothing.
const INERT: &[&str] = &["true", "echo hi", "printf '%s' x"];

const USES: &[&str] = &["$RD/f", "${RD}/f", "\"$RD/f\"", "\"${RD}/f\""];

fn command(wrapper: &str, body: &str) -> String {
    format!("RD=/var/tmp/x/rd; {}", wrapper.replace("{B}", body))
}

#[test]
fn a_subshell_body_forgets_what_it_may_set() {
    for wrapper in WRAPPERS {
        for setter in SETTERS {
            let command = command(wrapper, &format!("{setter}; cat $RD/f"));
            assert_ne!(cat_operand(&command).as_deref(), Some(OUTER), "{command:?}");
        }
    }
    // reviewer's three forms.
    for command in [
        "RD=/var/tmp/x/rd; ( RD=-f; cat $RD edit.sed )",
        "RD=/var/tmp/x/rd; echo $(RD=-f; cat $RD edit.sed)",
        "RD=/var/tmp/d-f/x; ( IFS=d; cat $RD/evil.sed )",
    ] {
        assert_eq!(cat_operand(command), None, "{command:?}");
    }
}

/// Precision kept: a body that sets nothing keeps the parent's value, and a
/// subshell's assignments never reach the parent after it.
#[test]
fn a_body_that_sets_nothing_keeps_the_value_and_lends_the_parent_nothing() {
    for wrapper in WRAPPERS {
        for inert in INERT {
            let command = command(wrapper, &format!("{inert}; cat $RD/f"));
            assert_eq!(cat_operand(&command).as_deref(), Some(OUTER), "{command:?}");
        }
    }
    for command in [
        "RD=/var/tmp/x/rd; ( RD=-f ); cat $RD/f",
        "RD=/var/tmp/x/rd; echo $(RD=-f; echo x); cat $RD/f",
        "RD=/var/tmp/x/rd; diff <(IFS=d; true) /dev/null; cat $RD/f",
        "RD=/var/tmp/x/rd; ( IFS=d ) && cat \"$RD/f\"",
    ] {
        assert_eq!(cat_operand(command).as_deref(), Some(OUTER), "{command:?}");
    }
}

// ---------------------------------------------------------- seeded sweep

/// SplitMix64 (zero-dep, deterministic).
struct SplitMix64(u64);

impl SplitMix64 {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[(self.next() % items.len() as u64) as usize]
    }
}

fn sweep_setting(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Invariant: inside a subshell-run body, a `$RD/…` word after a statement
/// that may set `RD` (or split it: `IFS`, unquoted) never resolves to the
/// parent's value; with only inert statements before it, it does.
#[test]
fn seeded_sweep_subshell_bodies_never_keep_a_value_they_may_have_changed() {
    let seed = sweep_setting("MW_SWEEP_SEED", 0x2677_5001);
    let mut rng = SplitMix64(seed);
    for case in 0..sweep_setting("MW_SWEEP_CASES", 200) {
        let setter = rng.next().is_multiple_of(2).then(|| rng.pick(SETTERS));
        let mut statements = vec![rng.pick(INERT)];
        statements.extend(setter);
        if rng.next().is_multiple_of(2) {
            statements.reverse();
        }
        let joiner = rng.pick(&["; ", " && "]);
        let used = rng.pick(USES);
        let body = format!("{}{joiner}cat {used}", statements.join(joiner));
        let command = command(rng.pick(WRAPPERS), &body);
        let resolved = cat_operand(&command);
        // `IFS` never splits a quoted use: there the parent's value is still
        // the word's, and forgetting it is only the brace rule's caution.
        if setter == Some("IFS=d") && used.starts_with('"') {
            continue;
        }
        if setter.is_some() {
            assert_ne!(
                resolved.as_deref(),
                Some(OUTER),
                "seed {seed:#x} case {case}: {command:?}"
            );
        } else {
            assert_eq!(
                resolved.as_deref(),
                Some(OUTER),
                "seed {seed:#x} case {case}: {command:?}"
            );
        }
    }
}
