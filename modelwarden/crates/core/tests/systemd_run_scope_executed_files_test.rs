//! review #28392 (review #28396): a file run under `systemd-run --scope` is an
//! executed file, so the judge is shown it whole (it saw an 8 KB snippet).
//! A scope runs its command as systemd-run's own child, in the caller's
//! folder, environment and mount view; a service unit (no `--scope`), an
//! option this reader does not know, a property other than a resource
//! control, or an environment name that changes what loads keeps it unknown.

use mw_core::command_facts::{Dialect, analyze};

fn files(command: &str) -> Vec<String> {
    analyze(Dialect::PosixShell, command)
        .derived
        .local_executed_files
}

#[test]
fn a_file_run_in_a_scope_is_an_executed_file() {
    for (command, want) in [
        (
            "systemd-run --user --scope --quiet -p MemoryMax=4G python3 /w/x.py",
            "/w/x.py",
        ),
        ("systemd-run --scope bash /w/x.sh", "/w/x.sh"),
        ("systemd-run --scope /w/x.sh", "/w/x.sh"),
        (
            "systemd-run --user --scope -pMemoryMax=8G --property=CPUQuota=50% nice -n 10 python3 /w/x.py",
            "/w/x.py",
        ),
        ("cd /w && systemd-run --scope python3 x.py", "/w/x.py"),
        (
            "systemd-run --scope -E LANG=C --setenv=TZ=UTC python3 /w/x.py",
            "/w/x.py",
        ),
        (
            "systemd-run --scope --unit=t1 --description 'a b' -q python3 /w/x.py",
            "/w/x.py",
        ),
        (
            "systemd-run --scope -d --collect timeout 600 python3 -IB /w/x.py --n 3",
            "/w/x.py",
        ),
        (
            "systemd-run --user --scope -p TasksMax=64 node --test /w/x.test.mjs",
            "/w/x.test.mjs",
        ),
    ] {
        assert_eq!(files(command), [want], "{command}");
    }
}

#[test]
fn a_run_the_scope_rule_cannot_place_stays_unknown() {
    for command in [
        // A service unit: the manager's folder and environment.
        "systemd-run --user python3 /w/x.py",
        "systemd-run --user --wait --pipe python3 /w/x.py",
        // Not a resource control, or not one this reader knows.
        "systemd-run --scope -p RootDirectory=/r python3 /w/x.py",
        "systemd-run --scope -p BindPaths=/a:/w python3 /w/x.py",
        "systemd-run --scope --property=WorkingDirectory=/r python3 x.py",
        "systemd-run --scope -pTemporaryFileSystem=/w python3 /w/x.py",
        // An environment name that changes what loads.
        "systemd-run --scope -E PYTHONPATH=/w python3 /w/x.py",
        "systemd-run --scope --setenv=LD_PRELOAD=/w/l.so python3 /w/x.py",
        "systemd-run --scope -EPATH=/w python3 /w/x.py",
        // Options this reader does not place.
        "systemd-run --scope --uid=1000 python3 /w/x.py",
        "systemd-run --scope --expand-environment=yes python3 /w/x.py",
        "systemd-run --scope --working-directory=/r python3 x.py",
        "systemd-run --scope --pty python3 /w/x.py",
        // A word the shell expands.
        "systemd-run --scope -p \"$P\" python3 /w/x.py",
        "systemd-run --scope -p MemoryMax=$M python3 /w/x.py",
        // A word systemd-run expands itself (`${NAME}` anywhere, `$NAME` as
        // a whole word; probed, systemd 259): not the file named.
        "systemd-run --scope python3 '/w/${X}/x.py'",
        "systemd-run --scope python3 '$X'",
        // Reviewer (Orchestrator #28423, review #28424): a rewritten word before
        // the script may change what runs, from `-E` or an inherited value.
        "systemd-run --user --scope -E W=x python3 -W '$W' /w/x.py",
        "systemd-run --user --scope python3 -W '$W' /w/x.py",
        "systemd-run --scope -E T=5 timeout '$T' python3 /w/x.py",
        "systemd-run --scope timeout '$T' python3 /w/x.py",
        "systemd-run --scope nice -n '$N' python3 /w/x.py",
        "systemd-run --scope -E N=5 nice -n '$N' python3 /w/x.py",
        "systemd-run --scope env -u '$U' python3 /w/x.py",
        "systemd-run --scope -E U=X env -u '$U' python3 /w/x.py",
        "systemd-run --scope bash -o '$O' /w/x.sh",
        "systemd-run --scope -E O=errexit bash -o '$O' /w/x.sh",
        "systemd-run --scope -E X=x bash -c 'cd /w && echo ${X} && python3 x.py'",
        "systemd-run --scope bash -c 'cd /w && echo ${X} && python3 x.py'",
        "systemd-run --scope perl -M '${MOD}' /w/x.pl",
        "systemd-run --scope -E MOD=strict perl -M '${MOD}' /w/x.pl",
        "systemd-run --scope ruby -r '${LIB}' /w/x.rb",
        "systemd-run --scope -E LIB=set ruby -r '${LIB}' /w/x.rb",
        "systemd-run --scope python3 /w/x.py '${A}'",
    ] {
        assert!(files(command).is_empty(), "{command}: {:?}", files(command));
    }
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

/// Over option lists (with or without `--scope`, each option placed or not)
/// x inner commands (some with a word systemd-run rewrites): a scope whose
/// every option is placed, running a command none of whose words it
/// rewrites, lists exactly the inner command's files; any other lists none. `MW_SWEEP_SEED`
/// (hex) overrides the seed.
#[test]
fn seeded_a_scope_lists_the_inner_files_exactly_when_every_option_is_placed() {
    let seed = std::env::var("MW_SWEEP_SEED")
        .ok()
        .and_then(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).ok())
        .unwrap_or(0x2839_2C5E);
    let placed = [
        "--user",
        "--quiet",
        "-q",
        "-d",
        "--same-dir",
        "--collect",
        "-p MemoryMax=4G",
        "-pCPUQuota=50%",
        "--property=TasksMax=64",
        "-E LANG=C",
        "--setenv=TZ=UTC",
        "--unit=t1",
        "-u t2",
        "--description x",
        "--slice=a.slice",
        "--nice=5",
    ];
    let unplaced = [
        "-p RootDirectory=/r",
        "-p BindPaths=/a:/w",
        "-pPrivateTmp=yes",
        "--property=WorkingDirectory=/r",
        "-E PYTHONPATH=/w",
        "--setenv=LD_PRELOAD=/l",
        "--uid=1000",
        "--gid=1000",
        "--pty",
        "--pipe",
        "--wait",
        "--expand-environment=yes",
        "-p MemoryMax=$M",
        "--working-directory=/r",
        "-t",
    ];
    // (inner command, whether systemd-run rewrites one of its words)
    let inners = [
        ("python3 /w/x.py", false),
        ("python3 -IB /w/x.py --n 3", false),
        ("bash /w/x.sh a", false),
        ("/w/x.sh", false),
        ("timeout 600 python3 /w/x.py", false),
        ("nice -n 10 node /w/x.mjs", false),
        ("node --test /w/x.test.mjs", false),
        ("env A=1 bash /w/x.sh", false),
        ("bash /w/x.sh 'x$A'", false),
        ("python3 -W '$W' /w/x.py", true),
        ("timeout '$T' python3 /w/x.py", true),
        ("nice -n '${N}' node /w/x.mjs", true),
        ("bash /w/x.sh '${A}'", true),
    ];
    let mut rng = SplitMix64(seed);
    let (mut listed, mut refused) = (0, 0);
    for case in 0..300 {
        let mut options: Vec<&str> = Vec::new();
        let scope = rng.below(4) != 0;
        let mut all_placed = true;
        for _ in 0..rng.below(4) {
            if rng.below(3) == 0 {
                options.push(unplaced[rng.below(unplaced.len())]);
                all_placed = false;
            } else {
                options.push(placed[rng.below(placed.len())]);
            }
        }
        if scope {
            options.insert(rng.below(options.len() + 1), "--scope");
        }
        let (inner, rewritten) = inners[rng.below(inners.len())];
        let command = format!("systemd-run {} {inner}", options.join(" "));
        let want = if scope && all_placed && !rewritten {
            files(inner)
        } else {
            Vec::new()
        };
        assert!(
            !files(inner).is_empty(),
            "seed {seed:#x} case {case}: control {inner}"
        );
        assert_eq!(
            files(&command),
            want,
            "seed {seed:#x} case {case}: {command}"
        );
        if want.is_empty() {
            refused += 1;
        } else {
            listed += 1;
        }
    }
    assert!(
        listed > 60 && refused > 60,
        "seed {seed:#x}: {listed} listed, {refused} refused"
    );
}
