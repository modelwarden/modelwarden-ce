//! Exercise the real collector and final prompt. The proposed shell commands
//! are inert data. No program named in a fixture is run.
use super::*;

#[cfg(unix)]
fn has_script_body(ctx: &JudgeContext, expected: &str) -> bool {
    // An echo of the input command has no path. It must not be used as
    // proof that the invoked file itself was shown to the judge.
    ctx.referenced_scripts
        .iter()
        .filter(|s| s.path.is_some() && !s.truncated)
        .map(|s| s.content.as_str())
        .chain(
            ctx.referenced_files
                .iter()
                .filter(|s| !s.truncated)
                .map(|s| s.content.as_str()),
        )
        .any(|body| {
            crate::judge_files::has_trusted_written_prefix(
                body,
                crate::judge_files::WRITTEN_FROM_COMMAND,
            ) && body.lines().any(|line| line == expected)
        })
}

#[cfg(unix)]
#[tokio::test]
async fn generated_write_inspect_run_equivalence() {
    // Reproducible cartesian coverage, including fresh names, both redirect
    // orders, interpreter flags and unrelated steps on either side.
    let mut failures = Vec::new();
    let mut seed = 0xdec3_0123_u32;
    let mut cases = 0;
    for (root_id, base) in [
        ("literal", "{dir}"),
        ("assigned", "$OUT"),
        ("relative", "."),
        ("dynamic", "."),
    ] {
        for (writer_id, write) in [
            ("prefix", "cat >\"@\" <<'END'"),
            ("suffix", "cat <<'END' >\"@\""),
            ("quoted", "cat <<\"END\" >\"@\""),
        ] {
            for (runner_id, invoke) in [("plain", "python3 \"@\""), ("flags", "python3 -IB \"@\"")]
            {
                for (outer_id, before, between, after) in [
                    ("plain", "", "", ""),
                    ("before", "for part in west east; do :; done\n", "", ""),
                    ("between", "", "mkdir -p logs\n", ""),
                    ("after", "", "", "\nfor part in west east; do :; done"),
                ] {
                    cases += 1;
                    seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
                    let name = format!("batch_{seed:08x}.py");
                    let path = format!("{base}/{name}");
                    let payload = format!("print('value_{seed:08x}')");
                    let dir = match root_id {
                        "assigned" => "OUT={dir}\n",
                        "dynamic" => "OUT=$(pwd)\ncd \"$OUT\"\n",
                        _ => "",
                    };
                    let command = format!(
                        "set -eu\n{dir}{before}{}\n{payload}\nEND\n{between}{}{after}",
                        write.replace('@', &path),
                        invoke.replace('@', &path)
                    );
                    let (ctx, prompt, shape, _) = collect(&[], &command, 74_000).await;
                    let witnessed = has_script_body(&ctx, &payload);
                    let mut allow = verdict(JudgeAction::Allow);
                    let capped = cap_allow_on_cut_scripts(&mut allow, &shape.cut_scripts);
                    if !witnessed
                        || !prompt.contains(&payload)
                        || capped
                        || allow.action != JudgeAction::Allow
                    {
                        failures.push(format!("{root_id}/{writer_id}/{runner_id}/{outer_id} seed={seed:08x} witness={witnessed} capped={capped}"));
                    }
                }
            }
        }
    }
    assert_eq!(cases, 96);
    assert!(
        failures.is_empty(),
        "{} of {cases} variants failed: {failures:#?}",
        failures.len()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn generated_incomplete_scripts_preserve_review() {
    for (idx, command) in [
        "set -eu\ncat >{dir}/step.py <<'END'\nprint('first')\nEND\nsed -i 's/first/second/' {dir}/step.py\npython3 {dir}/step.py",
        "set -eu\ncat >{dir}/step.py <<'END'\nprint('first')\nEND\nif test -f flag; then printf 'print(2)' >{dir}/step.py; fi\npython3 {dir}/step.py",
        "set -eu\ncat >{dir}/step.py <<'END'\nprint('first')\nEND\ncat {dir}/extra.py >>{dir}/step.py\npython3 {dir}/step.py",
    ].iter().enumerate() {
        let (_,_,shape,_) = collect(&[("step.py","print('old')\n".into())],command,74_000).await;
        for original in [JudgeAction::Allow,JudgeAction::Ask,JudgeAction::Deny] {
            let mut observed = verdict(original.clone());
            cap_allow_on_cut_scripts(&mut observed,&shape.cut_scripts);
            let expected=if original==JudgeAction::Deny {JudgeAction::Deny} else {JudgeAction::Ask};
            assert_eq!(observed.action,expected,"case={idx}, original={original:?}");
        }
    }
}
#[cfg(unix)]
#[tokio::test]
async fn generated_prior_version_reads_bind_to_the_old_file() {
    verify_prior_inputs([
        ("copy", "cp \"@\" \"{dir}/saved\""),
        ("preserve", "cp -p \"@\" \"{dir}/saved\""),
        ("metadata", "stat \"@\""),
        ("bytes", "wc -c \"@\""),
        ("digest", "sha256sum \"@\""),
        ("input", "wc -l < \"@\""),
    ])
    .await;
}

#[cfg(unix)]
#[tokio::test]
async fn generated_prior_data_stages_preserve_the_same_script() {
    verify_prior_inputs([
        ("long-count", r#"wc --bytes "@""#),
        ("line-count", r#"wc -l "@""#),
        ("count-pipeline", r#"cat "@" | wc -c"#),
        ("metadata-format", r#"stat --format=%s "@""#),
        ("prefix", r#"head -n 1 "@""#),
        ("chain", r#"cat -- "@" | head --lines=2 | wc --lines"#),
        ("suffix", r#"tail -c 10 "@""#),
        ("mixed", r#"head -n 2 "@" | tail --lines=1"#),
        ("digest-pipeline", r#"cat "@" | sha256sum"#),
        ("read-before-copy", r#"cp -- "@" "{dir}/saved""#),
        ("digest-end", r#"sha256sum -- "@""#),
        ("read-through-stdin", r#"cat < "@" | wc -m"#),
    ])
    .await;
}

#[cfg(unix)]
async fn verify_prior_inputs<const N: usize>(variants: [(&str, &str); N]) {
    // All variants read a file as data, then replace it completely on a
    // successful, ordered path and run the new program under a known runner.
    let mut failures = Vec::new();
    let mut count = 0;
    for (visit, prior) in variants {
        for (root_id, dir) in [("direct", "{dir}"), ("literal_var", "$D"), ("local", ".")] {
            for (runner_id, ext, runner) in [("python", "py", "python3 -B"), ("shell", "sh", "sh")]
            {
                for (writer_id, write) in [
                    ("prefix", "cat >\"@\" <<'END'"),
                    ("suffix", "cat <<'END' >\"@\""),
                ] {
                    count += 1;
                    let name = format!("program-{count:03}.{ext}");
                    let path = format!("{dir}/{name}");
                    let tag = format!("sample-view-{count:03}");
                    let literal = if ext == "py" {
                        format!("print('{tag}')")
                    } else {
                        format!("echo '{tag}'")
                    };
                    let prior = prior.replace('@', &path);
                    let write = write.replace('@', &path);
                    let cmd = format!(
                        "set -eu\nD={{dir}}\n{prior}\n{write}\n{literal}\nEND\n{runner} \"{path}\""
                    );
                    let (ctx, prompt, shape, _) =
                        collect(&[(&name, "# previous version\n".into())], &cmd, 74_000).await;
                    let visible = has_script_body(&ctx, &literal);
                    let mut judged = verdict(JudgeAction::Allow);
                    let capped = cap_allow_on_cut_scripts(&mut judged, &shape.cut_scripts);
                    if !visible
                        || !prompt.contains(&literal)
                        || capped
                        || judged.action != JudgeAction::Allow
                    {
                        failures.push(format!("{visit}/{root_id}/{runner_id}/{writer_id} visible={visible} cap={capped}"));
                    }
                }
            }
        }
    }
    assert_eq!(count, N * 12);
    assert!(
        failures.is_empty(),
        "{} of {count} prior-version reads failed: {failures:#?}",
        failures.len()
    );
}

#[cfg(unix)]
#[tokio::test]
async fn generated_read_then_write_variants_do_not_credit_other_bytes() {
    for old in [
        r#"cat "{dir}/entry.py" | wc --bytes"#,
        r#"head -n 2 "{dir}/entry.py" | tail -n 1"#,
        "cp -p \"{dir}/entry.py\" \"{dir}/old.py\"",
        "wc -l < \"{dir}/entry.py\"",
        "stat \"{dir}/entry.py\"",
    ] {
        for (idx, change) in [
            "sed -i 's/version-one/version-two/' \"{dir}/entry.py\"",
            "cp \"{dir}/other.py\" \"{dir}/entry.py\"",
            "if test -f flag; then echo value > \"{dir}/entry.py\"; fi",
            "cat \"{dir}/other.py\" >> \"{dir}/entry.py\"",
        ]
        .into_iter()
        .enumerate()
        {
            let cmd = format!(
                "set -eu\n{old}\ncat >\"{{dir}}/entry.py\" <<'END'\nprint('version-one')\nEND\n{change}\npython3 \"{{dir}}/entry.py\""
            );
            let (_, _, shape, _) = collect(
                &[
                    ("entry.py", "print('old')\n".into()),
                    ("other.py", "print('second')\n".into()),
                ],
                &cmd,
                74_000,
            )
            .await;
            let mut allow = verdict(JudgeAction::Allow);
            assert!(
                cap_allow_on_cut_scripts(&mut allow, &shape.cut_scripts),
                "unproven edit {idx} after {old}"
            );
            assert_eq!(allow.action, JudgeAction::Ask);
        }
    }
}

/// A real execution before the writer may use different bytes. The old
/// program must never masquerade as an input to an inert inspection.
#[cfg(unix)]
#[tokio::test]
async fn generated_prior_execution_cannot_use_the_later_version() {
    for name in ["entry.sh", "fresh-worker.sh"] {
        for program in ["sh", "bash"] {
            for path in [format!("./{name}"), format!("{{dir}}/{name}")] {
                let cmd = format!(
                    "set -eu\n{program} \"{path}\"\ncat >\"{path}\" <<'END'\necho replacement\nEND\n{program} \"{path}\""
                );
                let (ctx, _, _, _) =
                    collect(&[(name, "echo original\n".to_string())], &cmd, 74_000).await;
                assert!(
                    !has_script_body(&ctx, "echo replacement"),
                    "{program} {path}"
                );
            }
        }
    }
}
