//! review #26590 (review #26678): a self-contained literal `sed -i` edit of a
//! script that then runs is no prior writer (review #25418): the Judge reads
//! the file and the literal edit, and nothing caps its Allow. That held for a
//! literal path only. With the script's folder in a variable the same line
//! assigns (`RD=/abs; sed -i 's/a/b/' $RD/x.py && python3 $RD/x.py`), every
//! such call was capped into an Ask that expired: the `sed -i` arm read the
//! non-literal word as a possible option (`-e`, `-f`), though F5 had resolved
//! it. F5 records only literal absolute paths with no whitespace or glob, so
//! the word expands to exactly one word starting with `/`, never an option.
//! Commands are inert strings, never executed.

use mw_core::command_facts::{Dialect, UnplacedRunCause, analyze};

fn prior_writer(command: &str) -> bool {
    analyze(Dialect::PosixShell, command)
        .derived
        .unplaced_runs
        .iter()
        .any(|run| run.cause == UnplacedRunCause::PriorWriter)
}

const SET: &str = "RD=/var/tmp/x/rd; ";

#[test]
fn a_resolved_folder_variable_is_no_opaque_word() {
    for command in [
        "RD=/var/tmp/x/rd; sed -i 's/a/b/' $RD/gen.py && python3 $RD/gen.py",
        // #26590's shape: `|` delimiter, a numeric flag, quotes in the text.
        "RD=/var/tmp/x/rd; sed -i 's|assert n == \"a\"|assert n == '\"'\"'b'\"'\"'|1' $RD/gen.py && python3 $RD/gen.py && sed -n '1,5p' $RD/out.rs",
        "RD=/var/tmp/x/rd; sed -i 's/a/b/' ${RD}/gen.py; python3 ${RD}/gen.py",
        "RD=/var/tmp/x/rd; sed -i -e 's/a/b/g' -e '/^#/d' \"$RD/gen.py\" && python3 \"$RD/gen.py\"",
        "RD=/var/tmp/x/rd; S=$RD/sub; sed -i 's/ab/cd/' $S/gen.py && python3 $S/gen.py",
        "RD=/var/tmp/x/rd; sed -i.bak 's/a/b/' $RD/gen.py && python3 /var/tmp/x/rd/gen.py",
        // A subshell-run body that sets nothing keeps the value.
        "RD=/var/tmp/x/rd; ( sed -i 's/a/b/' $RD/gen.py && python3 $RD/gen.py )",
        "RD=/var/tmp/x/rd; echo $(sed -i 's/a/b/' $RD/gen.py) && python3 $RD/gen.py",
        // review #26780's control: the edit in parentheses, the run after.
        "RD=/var/tmp/x/rd; ( sed -i 's/a/b/' $RD/x.py ) && python3 $RD/x.py",
    ] {
        assert!(!prior_writer(command), "{command:?}");
    }
    // The literal spelling, as ruled (#25418).
    assert!(!prior_writer(
        "sed -i 's/a/b/' /var/tmp/x/rd/gen.py && python3 /var/tmp/x/rd/gen.py"
    ));
}

/// Only the word's spelling changed: an opaque program, a script file, a
/// resolved word used as the program, and an unresolved word anywhere before
/// `--` keep the prior writer.
#[test]
fn opaque_or_unresolved_forms_keep_the_prior_writer() {
    for command in [
        "RD=/var/tmp/x/rd; sed -i \"$EXPR\" $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i '1e echo hi' $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i 's/a/b/w /var/tmp/o' $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i -f edit.sed $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i $RD/prog $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i $OPT 's/a/b/' $RD/gen.py && python3 $RD/gen.py",
        "sed -i 's/a/b/' $X /var/tmp/x/rd/gen.py && python3 /var/tmp/x/rd/gen.py",
        // An unresolved word beside a resolved one, after a literal program:
        // F5 gave it no value, so it may still be `-f prog` or `-e '1e …'`.
        "RD=/var/tmp/x/rd; sed -i 's/a/b/' $X $RD/gen.py && python3 $RD/gen.py",
        "RD=/var/tmp/x/rd; sed -i -e 's/a/b/' $OPT \"$RD/gen.py\" && python3 $RD/gen.py",
        // Reviewer (Orchestrator #26775): a subshell-run body that changes the
        // variable (or IFS) before the edit; `$RD` there is `-f`, not `/…`.
        "RD=/var/tmp/x/rd; ( RD=-f; sed -i 's/a/b/' $RD edit.sed /var/tmp/x/rd/gen.py && python3 /var/tmp/x/rd/gen.py )",
        "RD=/var/tmp/x/rd; echo $(RD=-f; sed -i 's/a/b/' $RD edit.sed /var/tmp/x/rd/gen.py) && python3 /var/tmp/x/rd/gen.py",
        "RD=/var/tmp/d-f/x; ( IFS=d; sed -i 's/a/b/' $RD/evil.sed /var/tmp/target.py && python3 /var/tmp/target.py )",
        "RD=/var/tmp/d-f/x; echo $(IFS=d; sed -i 's/a/b/' $RD/evil.sed /var/tmp/target.py) && python3 /var/tmp/target.py",
        "RD=/var/tmp/x/rd; cat <(RD=-f; sed -i 's/a/b/' $RD edit.sed /var/tmp/x/rd/gen.py) && python3 /var/tmp/x/rd/gen.py",
        // Reviewer (#26827): a substitution in an unquoted here-document.
        "RD=/var/tmp/x/rd; cat <<EOF && python3 /var/tmp/x/rd/gen.py\n$(RD=-f; sed -i 's/a/b/' $RD edit.sed /var/tmp/x/rd/gen.py)\nEOF",
        "RD=/var/tmp/d-f/x; cat <<EOF >/dev/null && python3 /var/tmp/target.py\n$(IFS=d; sed -i 's/a/b/' $RD/evil.sed /var/tmp/target.py)\nEOF",
    ] {
        assert!(prior_writer(command), "{command:?}");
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

const SELF_CONTAINED: &[&str] = &[
    "'s/a/b/'",
    "'s|x == 1|x == 2|1'",
    "'s/a/b/g'",
    "'s/a/b\\.c/'",
    "'/^#/d'",
    "-e 's/a/b/' -e '/x/d'",
    "--expression='s/a/b/'",
];
const OPAQUE: &[&str] = &[
    "'1e echo hi'",
    "'s/a/b/w /var/tmp/o'",
    "'1r /var/tmp/o'",
    // review #27318: decoders write bytes the judge never saw.
    "'y/ab/cd/'",
    "'s/X/\\x72/'",
    "-f edit.sed",
    "\"$EXPR\"",
    "$OPT 's/a/b/'",
    "-e 's/a/b/' $OPT",
];
const SPELLINGS: &[&str] = &[
    "/var/tmp/x/rd/gen.py",
    "$RD/gen.py",
    "${RD}/gen.py",
    "\"$RD/gen.py\"",
    "\"${RD}/gen.py\"",
];
const IN_PLACE: &[&str] = &["-i", "-i.bak", "--in-place"];
const JOINS: &[&str] = &[" && ", "; "];

/// Invariant: a same-call `sed -i` edit of the script that then runs is a
/// prior writer exactly when its program is opaque, however the script's
/// path is spelled (literal, or a folder variable F5 resolved).
#[test]
fn seeded_sweep_prior_writer_follows_the_program_not_the_spelling() {
    let seed = sweep_setting("MW_SWEEP_SEED", 0x2659_0001);
    let mut rng = SplitMix64(seed);
    for case in 0..sweep_setting("MW_SWEEP_CASES", 200) {
        let opaque = rng.next().is_multiple_of(2);
        let program = rng.pick(if opaque { OPAQUE } else { SELF_CONTAINED });
        let command = format!(
            "{SET}sed {} {program} {}{}python3 {}",
            rng.pick(IN_PLACE),
            rng.pick(SPELLINGS),
            rng.pick(JOINS),
            rng.pick(SPELLINGS),
        );
        assert_eq!(
            prior_writer(&command),
            opaque,
            "seed {seed:#x} case {case}: {command:?}"
        );
    }
}
