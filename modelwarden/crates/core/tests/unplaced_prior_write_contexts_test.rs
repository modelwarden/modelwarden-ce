//! review #27270: a run the walker does not place (after a function definition, `eval`, `source` or a
//! `PATH` change; inside an `if`, a loop, a `case` or a function body) still runs what an earlier step
//! of the same shell wrote, so it is left unplaced as `PriorWriter`, as its plain twin is. A remote
//! run, and one started in another folder or root, run elsewhere and stay as they were.

use mw_core::command_facts::{Dialect, UnplacedRunCause, analyze};

/// The unplaced runs whose cause is an earlier writer, as `path` strings, sorted.
fn written_runs(command: &str) -> Vec<String> {
    let mut runs: Vec<String> = analyze(Dialect::PosixShell, command)
        .unplaced_runs()
        .iter()
        .filter(|run| run.cause == UnplacedRunCause::PriorWriter)
        .map(|run| run.path.clone())
        .collect();
    runs.sort();
    runs.dedup();
    runs
}

#[test]
fn a_run_the_walker_does_not_place_still_runs_what_an_earlier_step_wrote() {
    for (command, runs) in [
        (
            "f() { echo x > /w/run.sh; }; f && bash /w/run.sh",
            "/w/run.sh",
        ),
        ("f() { echo x > run.sh; }; f; bash run.sh", "run.sh"),
        (
            "f() { sed -i -f /w/e.sed /w/a.py; }; f && python3 /w/a.py",
            "/w/a.py",
        ),
        (
            "f() { :; }; echo x > /w/run.sh; bash /w/run.sh",
            "/w/run.sh",
        ),
        ("eval true; echo x > /w/run.sh; bash /w/run.sh", "/w/run.sh"),
        (
            "export PATH=/usr/bin:/bin; echo x > /w/run.sh; bash /w/run.sh",
            "/w/run.sh",
        ),
        (
            "source ./env.sh; cp /w/b.sh /w/run.sh; bash /w/run.sh",
            "/w/run.sh",
        ),
        (
            "echo x > /w/run.sh; if true; then bash /w/run.sh; fi",
            "/w/run.sh",
        ),
        (
            "echo x > /w/run.sh; for i in 1 2; do bash /w/run.sh; done",
            "/w/run.sh",
        ),
        (
            "echo x > /w/run.sh; case y in y) python3 /w/run.sh;; esac",
            "/w/run.sh",
        ),
        (
            "echo x > /w/run.sh; while false; do sh /w/run.sh; done",
            "/w/run.sh",
        ),
    ] {
        assert_eq!(written_runs(command), vec![runs.to_string()], "{command:?}");
    }
}

#[test]
fn runs_elsewhere_or_of_other_files_stay_placed() {
    for command in [
        "f() { echo x > /w/other.sh; }; f && bash /w/run.sh",
        "echo x > /w/other.sh; if true; then bash /w/run.sh; fi",
        "f() { :; }; bash /w/run.sh; echo x > /w/run.sh",
        "echo x > /w/run.sh; ssh build.example.test bash /w/run.sh",
        "echo x > run.sh; f() { :; }; env -C /elsewhere bash run.sh",
        "echo x > /w/run.sh; chroot /jail bash /w/run.sh",
        "echo x > /w/run.sh; if true; then bash -n /w/run.sh; fi",
    ] {
        assert_eq!(written_runs(command), Vec::<String>::new(), "{command:?}");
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

/// Writers of `{f}`, the file the runner runs.
const WRITERS: &[&str] = &[
    "echo x > {f}",
    "printf 'x' >> {f}",
    "cp /w/b.sh {f}",
    "mv /w/b.sh {f}",
    "sed -i -f /w/e.sed {f}",
    "curl -fsS -o {f} https://example.test/x",
    "cat > {f} <<'EOF'\nx\nEOF",
];
/// What comes before the write: each leaves the run unplaced by the walker.
const BEFORE: &[&str] = &[
    "",
    "f() { :; }; ",
    "eval true; ",
    "export PATH=/usr/bin:/bin; ",
    "source ./e.sh; ",
];
/// Where the run is: `{r}` is the runner.
const AROUND: &[&str] = &[
    "{r}",
    "if true; then {r}; fi",
    "for i in 1; do {r}; done",
    "case y in y) {r};; esac",
    "{ {r}; }",
];
const RUNNERS: &[&str] = &["bash {f}", "sh {f}", "python3 {f}", "node {f}"];
const FILES: &[&str] = &["/w/run.sh", "/w/sub/run.py"];
const SEPARATORS: &[&str] = &["; ", " && ", "\n"];

#[test]
fn seeded_sweep_an_unplaced_run_is_never_less_strict_than_its_plain_twin() {
    let seed: u64 = 0x2727_0001;
    let mut rng = Rng(seed);
    let mut counted = 0;
    for case in 0..400 {
        let file = rng.pick(FILES);
        let writer = rng.pick(WRITERS).replace("{f}", file);
        let before = rng.pick(BEFORE);
        let around = rng.pick(AROUND);
        let runner = rng.pick(RUNNERS).replace("{f}", file);
        // A here-document's delimiter must stand alone on its line.
        let separator = if writer.contains("<<") {
            "\n"
        } else {
            rng.pick(SEPARATORS)
        };
        let plain = written_runs(&format!("{writer}{separator}{runner}"));
        // The generator's own check: every writer leaves its plain twin unplaced.
        assert_eq!(
            plain,
            vec![file.to_string()],
            "seed {seed:#x} case {case}: generator: {writer:?} then {runner:?}"
        );
        let run = around.replace("{r}", &runner);
        let command = format!("{before}{writer}{separator}{run}");
        assert_eq!(
            written_runs(&command),
            plain,
            "seed {seed:#x} case {case}: less strict than its plain twin: {command:?}"
        );
        // And a write of another file in the same place never unplaces the run.
        let other = writer.replace(file, "/w/other.sh");
        let control = format!("{before}{other}{separator}{run}");
        assert_eq!(
            written_runs(&control),
            Vec::<String>::new(),
            "seed {seed:#x} case {case}: another file's write unplaced the run: {control:?}"
        );
        counted += 1;
    }
    assert_eq!(counted, 400, "seed {seed:#x}");
}
