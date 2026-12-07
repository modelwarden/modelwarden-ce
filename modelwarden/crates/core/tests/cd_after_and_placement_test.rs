//! judge-cd-after-and-placement (review #24172, review #24177/#24188, worker-1
//! #24181/#24204): a literal `cd D` after `&&` proves its folder for the
//! chain it gates when everything before it is content-safe (inert probes,
//! `mkdir`, `rmdir`, `rm`, no write redirection): the script after it is
//! placed, so the judge's reader shows it whole rather than the cut that
//! made `cut_script_cap` turn the judge's Allow into an Ask. A part that may
//! put a file's content or a link on the path keeps it unplaced. Pure text
//! fixtures; nothing runs.
use mw_core::command_facts::{CdBase, Dialect, analyze};

const W: &str = "/fixture/w";

/// The run's placement: each local start whose path ends with `name`, with
/// its base, from the proved list and the assumed and may-run lists.
fn placed(command: &str, name: &str) -> (Vec<CdBase>, Vec<CdBase>) {
    let facts = analyze(Dialect::PosixShell, command);
    let bases = |starts: &[mw_core::command_facts::LocalStart]| {
        starts
            .iter()
            .filter(|start| start.path.ends_with(name))
            .map(|start| start.base.clone())
            .collect::<Vec<_>>()
    };
    let mut elsewhere = bases(&facts.derived.local_assumed_starts);
    elsewhere.extend(bases(&facts.derived.local_may_run_starts));
    (bases(&facts.derived.local_executed_starts), elsewhere)
}

fn proved(command: &str, name: &str) -> bool {
    placed(command, name).0 == [CdBase::Proved(W.to_owned())]
}

fn unplaced(command: &str, name: &str) -> bool {
    let (starts, assumed) = placed(command, name);
    starts.is_empty() && assumed.is_empty()
}

#[test]
fn a_cd_after_a_content_safe_prefix_and_and_proves_its_folder() {
    for command in [
        // The card (`8d2d0e75`, worker-2) as written up to the run.
        format!(
            "mkdir -p ~/.cache/x && cd {W} && E={W}/ev && mkdir -p $E && TMPDIR=~/.cache/x timeout 900 bash persistent/tests/gate.sh {W}/b $E/run > $E/run.stdout"
        ),
        // review #24181 A-15: python behind a value and `timeout`, piped.
        format!(
            "mkdir -p /fixture/c && cd {W} && V=1 timeout 900 python3 persistent/tests/gate.sh {W}/x --only y >& {W}/o.log | tail -3"
        ),
        // review #24204 (reviewer's 20th): a fresh scratch folder first. The live
        // run's `env -i PATH=…` keeps it unplaced (see the next test); its
        // prefix before a plain run is placed.
        format!(
            "rm -r -- /tmp/x && mkdir -m 700 /tmp/x && cd {W} && date && bash persistent/tests/gate.sh"
        ),
        // review #24177/#24188.
        format!("mkdir -p {W}/sub && cd {W} && bash persistent/tests/gate.sh"),
        format!("mkdir -pv /fixture/c && cd {W} && bash persistent/tests/gate.sh"),
        format!("mkdir -pm 000 /fixture/c && cd {W} && bash persistent/tests/gate.sh"),
        format!("ls /fixture && rmdir /fixture/c && cd {W} && bash persistent/tests/gate.sh"),
        // review #24215: after a removal, a script word with a `/`.
        format!("rm -r /tmp/x && cd {W} && bash ./persistent/tests/gate.sh"),
    ] {
        assert!(
            proved(&command, "persistent/tests/gate.sh"),
            "{command}: {:?}",
            placed(&command, "persistent/tests/gate.sh")
        );
    }
}

/// Positive controls: the forms proved before this change still are.
#[test]
fn the_cd_forms_proved_before_still_are() {
    for command in [
        format!("cd {W} && bash rel.sh"),
        format!("mkdir -p /fixture/c; cd {W} && bash rel.sh"),
    ] {
        assert!(
            proved(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

/// After the chain, as on the base: a `cd` gated by `&&` gives what runs
/// after its chain no folder (reviewer's F1 rule, `model.rs`: a failed prefix
/// skips the `cd`, so that folder depends on more than whether `W` can be
/// entered; measured equal on base in `place-diag-m4`). A `cd` at the start
/// of the list keeps its assumed folder (control).
#[test]
fn after_the_chain_a_gated_cd_gives_no_folder_as_on_the_base() {
    for command in [
        format!("ls /fixture && cd {W} && true; bash rel.sh"),
        format!("ls /fixture && cd {W} && ls; bash rel.sh"),
        format!("ls /fixture && cd {W} && ls || bash rel.sh"),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
    let control = format!("cd {W} && ls; bash rel.sh");
    assert_eq!(
        placed(&control, "rel.sh"),
        (vec![], vec![CdBase::AssumedAfterChanges(W.to_owned())]),
        "{control}"
    );
}

/// Positive control for the may-run row: after a removal, a script word with
/// a `/` that only may run is still placed.
#[test]
fn after_a_removal_a_may_run_script_with_a_slash_is_placed() {
    let command = format!("rm -r /tmp/x && cd {W} && if true; then bash ./rel.sh; fi");
    assert!(
        !placed(&command, "rel.sh").1.is_empty(),
        "{command}: {:?}",
        placed(&command, "rel.sh")
    );
}

#[test]
fn a_cd_after_and_stays_unplaced_when_the_prefix_may_change_content() {
    for command in [
        // review #24177.
        format!("ln -sfn /tmp/x {W} && cd {W} && bash rel.sh"),
        format!("git checkout b && cd {W} && bash rel.sh"),
        // Content twins.
        format!("curl -fsS -o {W}/other.sh https://example.test/x && cd {W} && bash rel.sh"),
        format!("mv /tmp/y {W}/rel.sh && cd {W} && bash rel.sh"),
        format!("cp /tmp/y {W}/rel.sh && cd {W} && bash rel.sh"),
        format!("touch {W}/rel.sh && cd {W} && bash rel.sh"),
        format!("mkdir -p /fixture/c > {W}/rel.sh && cd {W} && bash rel.sh"),
        format!("$MK -p /fixture/c && cd {W} && bash rel.sh"),
        format!("./mkdir -p /fixture/c && cd {W} && bash rel.sh"),
        // review #24188: a function named like a content-free writer.
        format!("mkdir() {{ cp x {W}/rel.sh; }} && mkdir -p /fixture/c && cd {W} && bash rel.sh"),
        format!("mkdir() {{ :; }} && mkdir -p /fixture/c && cd {W} && bash rel.sh"),
        // A name the command defines as a function is never the system
        // program, whatever its body (review #24188). Kept unplaced three ways:
        // the function check, the folder a function call loses
        // (`note_function_call`), and a writing body walked at its definition
        // (place-g5b: the function check alone is an equivalent mutant).
        format!("mkdir() {{ ls; }} && mkdir -p /fixture/c && cd {W} && bash rel.sh"),
        // A call ahead of its definition in the text (a loop's next round)
        // runs the function, whose body the walk reaches only later.
        format!(
            "for i in 1 2; do mkdir -p /fixture/c && cd {W} && bash rel.sh; mkdir() {{ cp x {W}/rel.sh; }}; done"
        ),
        // Text the parser can't read (a backtick substitution with a
        // backslash) may hold a writer the walk never sees.
        format!("mkdir -p /fixture/c/`cp x {W}/rel.sh \\; echo d` && cd {W} && bash rel.sh"),
        // review #24215 + review #24497 (1) (bash 5.3.9): after a removal that
        // could delete a bare script name (same basename, glob, non-literal
        // operand, or recursive removal of its folder/ancestor), bash falls
        // back to `PATH`.
        format!("rm -f {W}/rel.sh && cd {W} && bash rel.sh"),
        format!("rm -r /fixture && cd {W} && bash rel.sh"),
        format!("rm -r {W} && cd {W} && bash rel.sh"),
        format!("rm -f {W}/*.sh && cd {W} && bash rel.sh"),
        format!("rm -f \"$TARGET\" && cd {W} && bash rel.sh"),
        // And where it only may run.
        format!("rm -r {W} && cd {W} && if true; then bash rel.sh; fi"),
        // Untrusted `PATH` under `env -i` stays unplaced (review #24497 (3)(i)).
        format!(
            "rm -r -- /tmp/x && mkdir -m 700 /tmp/x && cd {W} && date && env -i PATH=/fixture/fakebin HOME=/tmp/x bash persistent/tests/rel.sh"
        ),
        // A writer in an earlier `;` part ends it for good.
        format!("git checkout b; mkdir -p /fixture/c && cd {W} && bash rel.sh"),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

#[test]
fn only_what_the_cd_gates_through_and_gets_its_folder() {
    for command in [
        // F3: a `||` before the `cd` may skip it.
        format!("true || cd {W} && bash rel.sh"),
        // F4: after the chain, a part that may run because the prefix
        // failed. A prefix that isn't inert leaves no assumed folder, as on
        // the base.
        format!("mkdir -p /fixture/c && cd {W} && true; bash rel.sh"),
        format!("mkdir -p /fixture/c && cd {W} && true || bash rel.sh"),
        // F5: a redefined `cd`.
        format!("cd() {{ :; }} && cd {W} && bash rel.sh"),
        // From the starting folder only: a second `cd` joins two folders,
        // and `..` after a link is not where the text says.
        "mkdir -p /fixture/c && cd /fixture/a && cd ./w && bash rel.sh".to_owned(),
        "cd ./link && cd .. && bash ./rel.sh".to_owned(),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

/// review #24330 note 1 + review #24497 (1) + review #24491/#24498: removal at
/// use site keeps bare shell script names unplaced on EVERY route when an
/// operand could delete the script (same basename, glob, non-literal word,
/// `xargs`/`find -exec`, or recursive removal of `.`, `..`, its folder, or an
/// ancestor), while unrelated removals (`rm -r -- dirA dirB`, `rm -f out.log`,
/// `rm -r /tmp/x`), slash-qualified scripts, and interpreters stay placed.
#[test]
fn removal_at_use_site_unplaces_bare_shell_scripts_but_keeps_python_placed() {
    for command in [
        format!("rm -f {W}/rel.sh; cd {W} && bash rel.sh"),
        format!("cd {W} && rm -f rel.sh && bash rel.sh"),
        "rm -f rel.sh && bash rel.sh".to_owned(),
        format!("rm -f {W}/rel.sh; cd {W}; bash rel.sh"),
        "unlink rel.sh && bash rel.sh".to_owned(),
        format!("unlink {W}/rel.sh; cd {W} && sh rel.sh"),
        "rm -r . && bash rel.sh".to_owned(),
        "rm -r .. && bash rel.sh".to_owned(),
        "rm -r /tmp/x && bash rel.sh".to_owned(),
        format!("rm -r /fixture && cd {W} && bash rel.sh"),
        format!("rm -f {W}/*.sh; cd {W} && bash rel.sh"),
        format!("rm -f \"$F\"; cd {W} && bash rel.sh"),
        "find . -name '*.sh' -exec rm {} + && bash rel.sh".to_owned(),
        // review #24528 gap 1: start-relative recursive removal before entering
        // an absolute folder (the unknown starting folder could be `/abs`).
        "rm -r build; cd /abs/build && bash rel.sh".to_owned(),
        // review #24528 gap 2: lexical normalization (`./`, `//`, `/.`) in
        // `path_covers_dir` across both `;` and proved `&&` `cd ./W`.
        "rm -r W; cd ./W && bash rel.sh".to_owned(),
        "rm -r ./W; cd ./W && bash rel.sh".to_owned(),
        "rm -r W//sub/.; cd ./W/sub && bash rel.sh".to_owned(),
        "rm -r W; cd ./W; bash rel.sh".to_owned(),
        "rm -r ./W; cd ./W; bash rel.sh".to_owned(),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
    // Positive controls: a slash in the shell script path, unrelated removals
    // that cannot name the script (review #24491/#24498, review #24480 note a),
    // or a Python interpreter (which never searches PATH) stay placed.
    for (command, name) in [
        (
            format!("rm -f {W}/other; cd {W} && bash ./rel.sh"),
            "rel.sh",
        ),
        (format!("rm -r /tmp/x && cd {W} && bash rel.sh"), "rel.sh"),
        (format!("rmdir /tmp/x && cd {W} && bash rel.sh"), "rel.sh"),
        (
            format!("rm -rf /tmp/scratch && cd {W} && python3 harness_run.py"),
            "harness_run.py",
        ),
        (
            format!("rm -rf /tmp/scratch && cd {W} && python3 -IB harness_run.py"),
            "harness_run.py",
        ),
    ] {
        assert!(
            proved(&command, name),
            "{command}: {:?}",
            placed(&command, name)
        );
    }
    // Start-folder unrelated removal (review #24480 note a).
    for command in ["rm -f out.log && bash run.sh", "rm -r build && bash run.sh"] {
        let (sure, _) = placed(command, "run.sh");
        assert_eq!(sure, [CdBase::Start], "{command}: {sure:?}");
    }
    // review #24491/#24498 exact live shapes: `cd /abs && rm -r -- dirA dirB;
    // …; timeout 600 bash run.sh` keeps its assumed start.
    for command in [
        format!("cd {W} && rm -r -- dirA dirB; echo ok; timeout 600 bash run.sh"),
        format!(
            "cd {W} && python3 - <<'EOF'\nprint(1)\nEOF\nrm -r -- dirA dirB; timeout 600 bash run.sh"
        ),
    ] {
        let facts = analyze(Dialect::PosixShell, &command);
        let assumed: Vec<_> = facts
            .derived
            .local_assumed_starts
            .iter()
            .filter(|start| start.path.ends_with("run.sh"))
            .collect();
        assert!(
            !assumed.is_empty(),
            "{command}: expected assumed start to stay placed, got {:?}",
            facts.derived.local_assumed_starts
        );
    }
}

/// POSIX `cd -- DIR` terminates options without changing logical `cd`
/// semantics; `cd -P DIR` changes logical vs physical resolution and stays
/// unproved.
#[test]
fn cd_with_double_dash_proves_its_folder_while_physical_cd_stays_unproved() {
    for command in [
        format!("cd -- {W} && bash rel.sh"),
        format!("mkdir -p /fixture/c && cd -- {W} && bash rel.sh"),
        format!("set -euo pipefail; cd -- {W} && bash rel.sh"),
        format!("set -euo pipefail && cd -- {W} && bash rel.sh"),
    ] {
        assert!(
            proved(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
    for command in [
        format!("cd -P {W} && bash rel.sh"),
        "cd -- - && bash rel.sh".to_string(),
        "cd -- foo && bash rel.sh".to_string(),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

/// Stale-content `prior_writer` (review #24194, review #24226, review #24462):
/// a placed run preceded by a non-content-safe command records that writer's
/// sanitized name; a content-safe prefix records `None`.
#[test]
fn prior_writer_tracks_non_content_safe_commands_before_a_placed_run() {
    let writer = |command: &str, name: &str| {
        analyze(Dialect::PosixShell, command)
            .derived
            .local_executed_starts
            .into_iter()
            .find(|start| start.path.ends_with(name))
            .expect("placed start")
            .prior_writer
    };
    assert_eq!(
        writer(&format!("git checkout b; cd {W} && bash rel.sh"), "rel.sh").as_deref(),
        Some("git")
    );
    assert_eq!(
        writer(&format!("cd {W} && git pull && bash rel.sh"), "rel.sh").as_deref(),
        Some("git")
    );
    assert_eq!(
        writer(
            &format!("mkdir -p /fixture/c && cd {W} && timeout 900 bash rel.sh"),
            "rel.sh"
        ),
        None
    );
    assert_eq!(
        writer(
            &format!("set -euo pipefail && cd {W} && bash rel.sh"),
            "rel.sh"
        ),
        None
    );
    assert_eq!(
        writer(&format!("bash -c 'cd {W} && bash rel.sh'"), "rel.sh"),
        None
    );
    assert_eq!(
        writer(
            &format!("bash -c 'cd {W} && git pull && bash rel.sh'"),
            "rel.sh"
        )
        .as_deref(),
        Some("git")
    );
}

/// review #24497 (3)(i) + review #24491 (3)(i): literal `env [-i]` whose
/// assignments are all literal places scripts when `PATH` is unset or names
/// only safe system binary folders outside the active folder, while empty,
/// relative, non-literal, workspace, or untrusted `PATH` entries stay unplaced.
#[test]
fn env_safe_path_places_scripts_while_unsafe_path_stays_unplaced() {
    // Positive: Start folder & absolute script.
    for (command, name) in [
        (
            "env -i PATH=/usr/bin:/bin HOME=/tmp/x TMPDIR=/tmp/x timeout 60 python3 script.py"
                .to_owned(),
            "script.py",
        ),
        (
            format!(
                "env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp/x TMPDIR=/tmp/x timeout 60 python3 {W}/script.py"
            ),
            "script.py",
        ),
        ("env -i PATH=/usr/bin:/bin bash rel.sh".to_owned(), "rel.sh"),
    ] {
        let (sure, _) = placed(&command, name);
        assert_eq!(sure, [CdBase::Start], "{command}: {sure:?}");
    }

    // Positive: after `cd /abs` (including review #24204's `bash` shape).
    for (command, name) in [
        (
            format!(
                "cd {W} && env -i PATH=/usr/bin:/bin HOME=/tmp/x TMPDIR=/tmp/x timeout 60 python3 rel.py"
            ),
            "rel.py",
        ),
        (
            format!("cd {W} && env -i PATH=/usr/bin:/bin bash rel.sh"),
            "rel.sh",
        ),
        (
            format!(
                "rm -r -- /tmp/x && mkdir -m 700 /tmp/x && cd {W} && date && env -i PATH=/usr/bin HOME=/tmp/x bash persistent/tests/rel.sh"
            ),
            "rel.sh",
        ),
    ] {
        assert!(
            proved(&command, name),
            "{command}: {:?}",
            placed(&command, name)
        );
    }

    // Positive: inside a `for` loop (may-run).
    for (command, name) in [
        (
            format!(
                "for f in a b; do env -i PATH=/usr/bin:/bin HOME=/tmp/x TMPDIR=/tmp/x timeout 60 python3 {W}/rel.py; done"
            ),
            "rel.py",
        ),
        (
            format!(
                "cd {W} && for f in a b; do env -i PATH=/usr/bin:/bin HOME=/tmp/x TMPDIR=/tmp/x timeout 60 python3 rel.py; done"
            ),
            "rel.py",
        ),
    ] {
        let (_, may_run) = placed(&command, name);
        assert!(
            !may_run.is_empty(),
            "{command}: {:?}",
            placed(&command, name)
        );
    }

    // Negative controls: empty, relative, dot, workspace, untrusted, non-literal
    // `PATH`, other authority vars, and bare shell script after removal.
    for (command, name) in [
        (
            "env -i PATH=.:/usr/bin python3 script.py".to_owned(),
            "script.py",
        ),
        (
            "env -i PATH=:/usr/bin python3 script.py".to_owned(),
            "script.py",
        ),
        (
            "env -i PATH=/usr/bin: python3 script.py".to_owned(),
            "script.py",
        ),
        (
            "env -i PATH=/usr/bin::/bin python3 script.py".to_owned(),
            "script.py",
        ),
        (
            "env -i PATH=bin:/usr/bin python3 script.py".to_owned(),
            "script.py",
        ),
        (
            "env -i PATH=/usr/bin/.. python3 script.py".to_owned(),
            "script.py",
        ),
        (
            format!("cd {W} && env -i PATH={W}/bin:/usr/bin python3 rel.py"),
            "rel.py",
        ),
        (
            format!("cd {W} && env -i PATH={W}:/usr/bin python3 rel.py"),
            "rel.py",
        ),
        (
            "cd /usr/bin && env -i PATH=/usr/bin:/bin python3 rel.py".to_owned(),
            "rel.py",
        ),
        (
            "cd /usr && env -i PATH=/usr/bin:/bin python3 rel.py".to_owned(),
            "rel.py",
        ),
        (
            "env -i PATH=/fixture/fakebin python3 script.py".to_owned(),
            "script.py",
        ),
        ("env -i PATH=$X python3 script.py".to_owned(), "script.py"),
        (
            "env -i PATH=/usr/bin:/bin BASH_ENV=/tmp/x bash rel.sh".to_owned(),
            "rel.sh",
        ),
        (
            "env -i PATH=/usr/bin:/bin PYTHONPATH=/tmp/x python3 script.py".to_owned(),
            "script.py",
        ),
        (
            format!("cd {W} && rm -f rel.sh && env -i PATH=/usr/bin:/bin bash rel.sh"),
            "rel.sh",
        ),
    ] {
        assert!(
            unplaced(&command, name),
            "{command}: {:?}",
            placed(&command, name)
        );
    }
}

/// review #24575 item 1: the removal state is read where the script is
/// recorded, against that run's own folder. A child shell's own `cd` can't
/// clear it, a removal inside a subshell that has returned still counts, and
/// so does a removal later in the proved chain.
#[test]
fn a_removal_counts_across_child_shells_and_after_the_proving_cd() {
    for command in [
        format!("rm -f {W}/rel.sh && cd {W} && (cd /tmp; ls) && bash rel.sh"),
        format!("rm -f {W}/rel.sh && cd {W} && bash -c 'cd /tmp; ls' && bash rel.sh"),
        format!("cd {W} && ls && rm -f rel.sh && bash rel.sh"),
        format!("cd {W} && (rm -f rel.sh) && bash rel.sh"),
        // review #24579.
        format!("(cd {W} && rm -f rel.sh); cd {W} && bash rel.sh"),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

/// review #24575 item 2: an implicit-fd `>&` with a dynamic target may write a
/// file (bash sends stdout and stderr there unless the word is digits or
/// `-`), so it ends the content-safe prefix. Literal descriptor duplication
/// doesn't.
#[test]
fn a_dynamic_implicit_fd_duplication_ends_the_content_safe_prefix() {
    for command in [
        format!("echo x >& $F && cd {W} && bash rel.sh"),
        format!("ls >&\"$F\" && cd {W} && bash rel.sh"),
        format!("echo x >& ${{F:-out}} && cd {W} && bash rel.sh"),
    ] {
        assert!(
            unplaced(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
    for command in [
        format!("echo x >&2 && cd {W} && bash rel.sh"),
        format!("ls 2>&1 && cd {W} && bash rel.sh"),
        format!("echo x 1>&2 && cd {W} && bash rel.sh"),
    ] {
        assert!(
            proved(&command, "rel.sh"),
            "{command}: {:?}",
            placed(&command, "rel.sh")
        );
    }
}

/// review #24616 item 1: a removal under a folder-changing wrapper (`env -C`,
/// `--chdir`) runs in a folder this walk doesn't track, so a relative
/// recursive removal there is unknown and a later bare script stays
/// unplaced. An absolute removal or an unrelated basename stays exact.
#[test]
fn a_relative_removal_under_a_folder_changing_wrapper_is_unknown() {
    let misses: Vec<String> = [
        format!("cd {W} && env -C .. rm -r w && bash rel.sh"),
        format!("cd {W} && env -C /fixture rm -r w && bash rel.sh"),
        format!("cd {W} && env --chdir=/fixture rm -rf w && bash rel.sh"),
    ]
    .into_iter()
    .filter(|command| !unplaced(command, "rel.sh"))
    .collect();
    assert!(misses.is_empty(), "still placed: {misses:#?}");
    let misses: Vec<String> = [
        format!("cd {W} && env -C /tmp rm -r /tmp/x && bash rel.sh"),
        format!("cd {W} && env -C /tmp rm -f x.log && bash rel.sh"),
    ]
    .into_iter()
    .filter(|command| !proved(command, "rel.sh"))
    .collect();
    assert!(misses.is_empty(), "lost their proof: {misses:#?}");
}

/// review #24654: a wrapper that may change its child's root or mount view
/// (`chroot`, `sudo -R`, `unshare -R`/`-m`, `nsenter`) makes even an absolute
/// removal unknown: `/w` in a child rooted at `/fixture` is the caller's
/// `/fixture/w`. A same-root folder change keeps absolute tracking (the
/// `env -C` controls above).
#[test]
fn a_removal_under_a_root_changing_wrapper_is_unknown() {
    let misses: Vec<String> = [
        format!("cd {W} && chroot /fixture rm -r /w && bash rel.sh"),
        format!("cd {W} && sudo -R /fixture rm -r /w && bash rel.sh"),
        format!("cd {W} && unshare -R /fixture rm -r /w && bash rel.sh"),
        format!("cd {W} && unshare -m rm -r /srv/x && bash rel.sh"),
        format!("cd {W} && nsenter -m -t 1 rm -r /srv/x && bash rel.sh"),
    ]
    .into_iter()
    .filter(|command| !unplaced(command, "rel.sh"))
    .collect();
    assert!(misses.is_empty(), "still placed: {misses:#?}");
}
