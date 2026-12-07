//! Reviewer `bf1765bf` (review #27488): a later mention of a file the command writes counts as only
//! reading or running it when a reader names it, or a runner (a shell or interpreter) runs it as
//! its script behind options that keep it running that script alone. Inline code, a script on
//! stdin, a module of the runner's own choosing, or a later argument of another script may write
//! the file, so the heredoc's body is never kept as what a later run executes.

use std::cell::Cell;
use std::path::Path;

use mw_core::command_facts::{Dialect, analyze};

const WRITE: &str = "D=/w\ncat > x.py <<'EOF'\nprint('mw-inline-new')\nEOF\n";
const RUN: &str = "\npython3 x.py";

/// Whether the walk keeps the heredoc's body for `/w/x.py`.
fn body_kept(text: &str) -> bool {
    let facts = analyze(Dialect::PosixShell, text);
    let refused = |_: &Path| false;
    let bases = super::Bases {
        root: Some(Path::new("/w")),
        home: Some(Path::new("/h")),
        refused: &refused,
        unnamed: Cell::new(false),
    };
    super::collect(text, &facts, &bases)
        .iter()
        .any(|file| file.path == Path::new("/w/x.py") && file.content.is_some())
}

#[test]
fn inline_code_stdin_scripts_and_script_arguments_never_keep_the_body() {
    for step in [
        // reviewer's three shapes.
        "timeout 10 bash -c 'sed -i -f e.sed ./x.py'",
        "timeout 10 bash -c 'cp /w/b.py ./x.py'",
        "python3 -c \"import shutil; shutil.copy('/w/b.py','./x.py')\" ./x.py",
        // The same without a wrapper (as on master before the fix).
        "bash -c 'sed -i -f e.sed ./x.py'",
        "sh -c 'cp /w/b.py x.py'",
        "bash -lc 'cp /w/b.py ./x.py'",
        "python3 -c \"open('x.py','w')\"",
        "node -e \"require('fs').copyFileSync('b.py','x.py')\"",
        "node --eval \"require('fs').copyFileSync('b.py','x.py')\"",
        "ruby -e \"File.write('x.py', File.read('b.py'))\"",
        // A script on stdin, given the file as an argument.
        "sh -s ./x.py < e.sh",
        "bash -s -- x.py < e.sh",
        "python3 - ./x.py < e.py",
        // The file as a later argument of another script.
        "python3 helper.py ./x.py",
        "bash fix.sh x.py",
        "nice python3 helper.py /w/x.py",
        // A module of the runner's own choosing.
        "python3 -m zipfile -e a.zip ./x.py",
        // An option spelled through an expansion may be `-c`.
        "bash \"$OPT\" x.py",
        "python3 $OPT x.py",
        // A script spelled through an unknown variable may start with `-c`.
        "python3 $OPT/x.py",
        "bash *.sh x.py",
        "bash `pick` x.py",
        // A code word spelled exactly as the file is still code.
        "node -e x.py",
        // Reviewer `bf1765bf` round 2: a word that substitutes a command runs it
        // first, whatever reads or runs the word, and wherever it stands.
        "cat ./$(cp /w/b.py /w/x.py)/x.py",
        "bash ./$(cp /w/b.py /w/x.py)/x.py",
        "bash -- $(cp /w/b.py /w/x.py)/x.py",
        "./$(cp /w/b.py /w/x.py)/x.py",
        "python3 - < ./$(cp /w/b.py /w/x.py)/x.py",
        "timeout 10 python3 \"./$(cp /w/b.py /w/x.py)/x.py\"",
        // An expansion the text does not set may split into a script and its
        // arguments (`OPT='helper.py .'`), before or after `--`.
        "python3 ./$OPT/x.py",
        "bash -- $OPT/x.py",
        "python3 -- ./$OPT/x.py",
        // A variable set to a path with a space splits the same way.
        "S='/w /w'; python3 $S/x.py",
        // A test reporter is a module node loads and runs.
        "node --test-reporter=./evil.js --test x.py",
        "node --test-reporter=./evil.js x.py",
    ] {
        let text = format!("{WRITE}{step}{RUN}");
        assert!(!body_kept(&text), "{text:?}: the body must not be kept");
    }
}

#[test]
fn reads_and_script_runs_keep_the_body() {
    assert!(body_kept(&format!("{WRITE}python3 x.py")), "the bare run");
    for step in [
        "cat ./x.py",
        "wc -l x.py",
        "chmod +x x.py",
        "python3 x.py",
        "timeout 10 python3 -u x.py",
        "python3 -B ./x.py arg",
        "python3 -W ignore x.py",
        "python3 -m pytest x.py",
        "python3 -- x.py",
        "nice -n 5 python3 -uB x.py",
        "bash -eu x.py",
        "bash -o pipefail x.py",
        // The script through this shell's own literal path variable, or a
        // spelling whose first character is written out.
        "python3 $D/x.py",
        "timeout 10 python3 \"$D/x.py\"",
        "bash -e $D/x.py",
        "cat \"$D\"/x.py",
        // After `--`, through the literal scope or home.
        "python3 -- $D/x.py",
        "bash -- \"$D/x.py\"",
        // Node's built-in reporters load nothing of the command's.
        "node --test-reporter=spec --test x.py",
        "node --test-reporter=tap x.py",
    ] {
        let text = format!("{WRITE}{step}{RUN}");
        assert!(body_kept(&text), "{text:?}: the body must be kept");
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

/// Every step built so the file is only read, or run as a runner's script behind a known
/// option, keeps the body; every step that puts the file inside inline code, after a stdin
/// script, after another script, or behind a module of the runner's choosing keeps none. The
/// expectation comes from how the step was built, never from the walk.
#[test]
fn seeded_sweep_only_reads_and_script_runs_keep_the_body() {
    let seed: u64 = 0x2748_8001;
    let mut rng = Rng(seed);
    let wrappers = [
        "",
        "timeout 10 ",
        "nice ",
        "nohup ",
        "stdbuf -oL ",
        "nice -n 5 timeout 9 ",
    ];
    let spellings = ["x.py", "./x.py", "/w/x.py", "$D/x.py", "\"$D/x.py\""];
    let (mut kept, mut dropped) = (0, 0);
    for case in 0..600 {
        let wrapper = rng.pick(&wrappers);
        let file = rng.pick(&spellings);
        let (step, keep) = match rng.next() % 9 {
            0 => (
                format!(
                    "{} {file}",
                    rng.pick(&["cat", "head -n 3", "wc -c", "ls -l", "sha256sum"])
                ),
                true,
            ),
            1 => (
                format!(
                    "{} {}{file}{}",
                    rng.pick(&["python3", "python"]),
                    rng.pick(&["", "-u ", "-B ", "-W ignore ", "-m pytest ", "-- ", "-uB "]),
                    rng.pick(&["", " arg", " --flag v"]),
                ),
                true,
            ),
            2 => (
                format!(
                    "{} {}{file}",
                    rng.pick(&["bash", "sh", "zsh", "dash", "ksh"]),
                    rng.pick(&["", "-e ", "-eu ", "-x ", "-o pipefail ", "--norc "]),
                ),
                true,
            ),
            3 => (
                format!(
                    "{} {} 'sed -i -f e.sed {file}'",
                    rng.pick(&["bash", "sh", "zsh", "dash", "ksh"]),
                    rng.pick(&["-c", "-lc", "-ec", "-xc", "-o pipefail -c"]),
                ),
                false,
            ),
            4 => (
                match rng.next() % 3 {
                    0 => format!("python3 -c \"open('{file}','w')\""),
                    1 => format!(
                        "node {} \"require('fs').copyFileSync('b.py','{file}')\"",
                        rng.pick(&["-e", "--eval", "-p", "--print"])
                    ),
                    _ => format!("ruby -e \"File.write('{file}', '')\""),
                },
                false,
            ),
            5 => (
                match rng.next() % 2 {
                    0 => format!("{} -s {file} < e.sh", rng.pick(&["bash", "sh", "zsh"])),
                    _ => format!("python3 - {file} < e.py"),
                },
                false,
            ),
            6 => (
                format!(
                    "{} {}{}",
                    rng.pick(&[
                        "python3 helper.py ",
                        "bash fix.sh ",
                        "node tool.mjs ",
                        "ruby t.rb "
                    ]),
                    rng.pick(&["", "--in ", "-o "]),
                    file
                ),
                false,
            ),
            7 => (
                format!(
                    "python3 -m {} {file}",
                    rng.pick(&["zipfile -e a.zip", "shutil", "compileall", "http.server"])
                ),
                false,
            ),
            // A word that substitutes a command, or (for a runner) an
            // expansion the text does not set, ending in the file's name.
            _ => {
                let user = rng.pick(&[
                    "cat",
                    "head -n 3",
                    "python3",
                    "bash",
                    "bash --",
                    "python3 --",
                ]);
                let runner = user.starts_with("python3") || user.starts_with("bash");
                let word = if runner && rng.next().is_multiple_of(2) {
                    rng.pick(&["./$OPT/x.py", "$OPT/x.py", "./${OPT}/x.py"])
                        .to_string()
                } else {
                    rng.pick(&[
                        "./$(C /w/b.py /w/x.py)/x.py",
                        "\"./$(C /w/b.py /w/x.py)/x.py\"",
                        "$(C /w/b.py /w/x.py)/w/x.py",
                        "./$(C /w/b.py /w/x.py)x.py",
                        "./`C /w/b.py /w/x.py`/x.py",
                    ])
                    .replace('C', rng.pick(&["cp", "mv", "cp -f"]))
                };
                (format!("{user} {word}"), false)
            }
        };
        let text = format!("{WRITE}{wrapper}{step}{RUN}");
        assert_eq!(
            body_kept(&text),
            keep,
            "seed {seed:#x} case {case}: {text:?} must {} the body",
            if keep { "keep" } else { "not keep" }
        );
        if keep {
            kept += 1;
        } else {
            dropped += 1;
        }
    }
    assert!(
        kept > 100 && dropped > 300,
        "seed {seed:#x}: kept {kept}, dropped {dropped}"
    );
}
