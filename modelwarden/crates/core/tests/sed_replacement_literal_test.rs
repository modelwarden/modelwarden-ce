//! review #27318 (review #27303): a self-contained `sed -i` edit (review #25418) is no prior writer
//! because every byte it writes is a byte of the file the judge was shown or a literal in the
//! command. A replacement escape that makes bytes (`\xHH`, `\oNNN`, `\dNNN`, `\cX`) or changes case
//! (`\U`, `\L`, `\u`, `\l`, `\E`), and the `y` transliteration, are decoders whose output appears
//! nowhere the judge looked, so such an edit is a prior writer. Literal text, `&`, `\0`-`\9`, `\n`,
//! `\t`, an escaped newline and escaped punctuation (the delimiter, `\\`, `\&`, `\.`) stay
//! self-contained, and an escape in the pattern only matches. Commands are inert strings.

use mw_core::command_facts::{Dialect, UnplacedRunCause, analyze};

fn prior_writer(command: &str) -> bool {
    analyze(Dialect::PosixShell, command)
        .derived
        .unplaced_runs
        .iter()
        .any(|run| run.cause == UnplacedRunCause::PriorWriter)
}

/// The `sed -i` spellings the self-contained check reads; `{p}` is the program.
const FORMS: &[&str] = &[
    "sed -i '{p}' run.sh && bash run.sh",
    "sed -i -e '{p}' run.sh; bash run.sh",
    "sed -i --expression='{p}' run.sh && bash run.sh",
    "sed -i '' '{p}' run.sh && sh run.sh",
    "sed -i.bak '{p}' /w/run.sh && bash /w/run.sh",
];

#[test]
fn a_replacement_escape_that_makes_or_recases_bytes_is_a_prior_writer() {
    for program in [
        r"s/X/\x72\x6d/",
        r"s/X/\o162/",
        r"s/X/\d114/",
        r"s/X/\cA/",
        r"s/.*/\U&/",
        r"s/.*/\L&/",
        r"s/a/\ub/",
        r"s/A/\lB/",
        r"s/a/\Ub\E/",
        r"s|X|\x72|g",
        r"/^#/d;s/X/\x72/",
        "y/ab/cd/",
        "y/abcdefghijklmnopqrstuvwxyz/nopqrstuvwxyzabcdefghijklm/",
    ] {
        for form in FORMS {
            let command = form.replace("{p}", program);
            assert!(prior_writer(&command), "{command:?}");
        }
    }
}

#[test]
fn a_literal_replacement_stays_self_contained() {
    for program in [
        "s/a/b/",
        r"s/a/b\n/",
        r"s/ */\t/g",
        r"s/a/\&/",
        r"s/\(a\)\(b\)/\2\1&/",
        r"s/a/\0x/",
        r"s/a/b\/c/",
        r"s|a|b\|c|",
        r"s/a/b\.c\-d/",
        r"s/a/b\\c/",
        "s/a/b\\\nc/",
        r"s/\x41/b/",
        r"/\x41/d",
        "s/a/b/;/^#/d",
    ] {
        for form in FORMS {
            let command = form.replace("{p}", program);
            assert!(!prior_writer(&command), "{command:?}");
        }
    }
}

/// SplitMix64, the shared seeded generator shape.
struct Rng(u64);

impl Rng {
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

/// Replacement parts whose output is the file's bytes or a literal of the command.
const LITERAL: &[&str] = &[
    "a", "foo", "1", " ", "-", "_", "&", r"\n", r"\t", r"\&", r"\1", r"\0", r"\/", r"\.", r"\\",
    r"\-", r"\(", r"\:",
];
/// Replacement parts that make or recase bytes.
const DECODER: &[&str] = &[
    r"\x72", r"\x6D", r"\o162", r"\d114", r"\cA", r"\U", r"\L", r"\u", r"\l", r"\E",
];
const RUNNERS: &[&str] = &["bash {f}", "sh {f}", "python3 {f}"];
const FILES: &[&str] = &["run.sh", "/w/sub/run.py"];
const JOINTS: &[&str] = &[" && ", "; ", "\n"];

#[test]
fn seeded_sweep_a_sed_edit_is_a_prior_writer_exactly_when_it_decodes() {
    let seed: u64 = 0x2731_8001;
    let mut rng = Rng(seed);
    let (mut decoding, mut literal) = (0, 0);
    for case in 0..400 {
        let file = rng.pick(FILES);
        let runner = rng.pick(RUNNERS).replace("{f}", file);
        let joint = rng.pick(JOINTS);
        let form = rng.pick(&[
            "sed -i '{p}' {f}",
            "sed -i -e '{p}' {f}",
            "sed -i.bak '{p}' {f}",
        ]);
        let parts = 1 + rng.next() % 4;
        let mut replacement = String::new();
        let mut decodes = false;
        for _ in 0..parts {
            if rng.next().is_multiple_of(4) {
                replacement.push_str(rng.pick(DECODER));
                decodes = true;
            } else {
                replacement.push_str(rng.pick(LITERAL));
            }
        }
        let program = if rng.next().is_multiple_of(10) {
            decodes = true;
            "y/ab/cd/".to_string()
        } else {
            format!(r"s/\(a\)/{replacement}/g")
        };
        let edit = form.replace("{p}", &program).replace("{f}", file);
        let command = format!("{edit}{joint}{runner}");
        assert_eq!(
            prior_writer(&command),
            decodes,
            "seed {seed:#x} case {case}: decodes={decodes}: {command:?}"
        );
        // The generator's own check: a plain write of the file is a prior writer of the run.
        let plain = format!("echo x > {file}{joint}{runner}");
        assert!(
            prior_writer(&plain),
            "seed {seed:#x} case {case}: generator: {plain:?}"
        );
        // And an edit of another file never is.
        let other = form.replace("{p}", &program).replace("{f}", "/w/other.txt");
        let control = format!("{other}{joint}{runner}");
        assert!(
            !prior_writer(&control),
            "seed {seed:#x} case {case}: another file's edit: {control:?}"
        );
        if decodes {
            decoding += 1;
        } else {
            literal += 1;
        }
    }
    assert!(
        decoding > 100 && literal > 100,
        "seed {seed:#x}: decoding {decoding}, literal {literal}"
    );
}
