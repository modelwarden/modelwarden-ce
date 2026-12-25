use mw_core::{
    config::{JudgeProvider, JudgeReviewPolicy, ModelWardenConfig},
    review_policy::{
        DEFAULT_REVIEW_REASON, apply_default_review_policy,
        apply_default_review_policy_with_bypass, trusted_bypass,
    },
    types::{HeuristicVerdict, ToolCall},
};

fn review_config() -> ModelWardenConfig {
    let mut config = ModelWardenConfig::default_valid();
    config.heuristics_only = false;
    config.judge.review_policy = JudgeReviewPolicy::AllTools;
    config.judge.provider_chain = vec![JudgeProvider {
        enabled: true,
        license_provider: None,
        provider_ref: None,
        model: "judge".into(),
        endpoint: "http://judge.invalid/v1/chat/completions".into(),
        api_key_ref: None,
        api_key: "test-key".into(),
        reasoning_effort: None,
        ..JudgeProvider::default()
    }];
    config
}

fn tool(name: &str, arguments: serde_json::Value) -> ToolCall {
    ToolCall {
        provider: "test".into(),
        call_id: "call-review-policy".into(),
        name: name.into(),
        arguments,
        index: None,
    }
}

#[test]
fn precomputed_bypass_helper_is_equivalent_to_existing_policy_api() {
    let mut trusted_config = review_config();
    trusted_config.allowlist = vec!["read_*".into()];
    let trusted_call = tool("read_file", serde_json::json!({"path": "/tmp/input"}));
    let untrusted_config = review_config();
    let untrusted_call = tool("write_file", serde_json::json!({"path": "/tmp/output"}));

    for (config, call) in [
        (&trusted_config, &trusted_call),
        (&untrusted_config, &untrusted_call),
    ] {
        for verdict in [
            HeuristicVerdict::Allow,
            HeuristicVerdict::Flag("existing_flag".into()),
            HeuristicVerdict::Block("existing_block".into()),
        ] {
            let expected = apply_default_review_policy(call, verdict.clone(), config);
            let actual = apply_default_review_policy_with_bypass(
                verdict,
                config,
                trusted_bypass(call, config),
            );
            assert_eq!(actual, expected);
        }
    }

    assert_eq!(
        apply_default_review_policy_with_bypass(HeuristicVerdict::Allow, &untrusted_config, false,),
        HeuristicVerdict::Flag(DEFAULT_REVIEW_REASON.into())
    );
}

#[test]
fn trusted_precheck_is_independent_of_the_current_heuristic_verdict() {
    let mut config = review_config();
    config.safe_bash_commands = vec!["git".into()];
    let call = tool("bash", serde_json::json!({"command": "git status"}));

    let trusted = trusted_bypass(&call, &config);
    assert!(trusted);
    assert_eq!(
        apply_default_review_policy_with_bypass(
            HeuristicVerdict::Flag("heuristic_flag".into()),
            &config,
            trusted,
        ),
        HeuristicVerdict::Flag("heuristic_flag".into())
    );
    assert_eq!(
        apply_default_review_policy_with_bypass(
            HeuristicVerdict::Block("heuristic_block".into()),
            &config,
            trusted,
        ),
        HeuristicVerdict::Block("heuristic_block".into())
    );
}

#[test]
fn trusted_bypass_rejects_prefixes_that_cross_component_or_token_boundaries() {
    let mut config = review_config();
    config.trusted_directories = vec!["/srv/workspace/project".into()];
    config.safe_bash_commands = vec!["ls".into()];
    config.allowlist = vec!["read_*".into()];

    assert!(trusted_bypass(
        &tool(
            "write_file",
            serde_json::json!({"path": "/srv/workspace/project/src/main.rs"}),
        ),
        &config,
    ));
    assert!(!trusted_bypass(
        &tool(
            "write_file",
            serde_json::json!({"path": "/srv/workspace/projectile/private.txt"}),
        ),
        &config,
    ));
    assert!(!trusted_bypass(
        &tool("bash", serde_json::json!({"command": "lsof -i"})),
        &config,
    ));
    assert!(!trusted_bypass(
        &tool("write_file", serde_json::json!({"content": "no path"})),
        &config,
    ));
}

/// R7b (shared-command-parser plan T1.3): every executed program must be
/// safe-listed. Commands use harmless placeholders only.
#[test]
fn trusted_bypass_requires_every_executed_program_to_be_safe_listed() {
    let mut config = review_config();
    config.safe_bash_commands = vec![
        "ls".into(),
        "wc".into(),
        "git status".into(),
        "mwmarker*".into(),
    ];
    let cases: &[(&str, bool)] = &[
        ("ls -la", true),
        ("ls | wc -l", true),
        ("mwmarkertwo --x", true),
        ("ls; mwmarkercmd2x", true),
        ("ls; touch /tmp/mw-x", false),
        ("ls && touch /tmp/mw-x", false),
        ("ls $(touch /tmp/mw-x)", false),
        ("git status && git log", false),
        ("git status --short", true),
        ("bash -c 'ls'", false),
        ("\"$X\" -la", false),
        ("if true; then ls; fi", false),
        ("lsof -i", false),
        ("ls; X=$(touch /tmp/mw-x)", false),
        // Commit a1c9b5652 (Wave 3) rejects safe-listed commands carrying shell
        // redirections or env overrides from bypassing Judge review.
        ("ls > /tmp/mw-out.txt", false),
        ("X=1", false),
        ("./ls -la", false),
    ];
    let mismatches: Vec<String> = cases
        .iter()
        .filter_map(|(command, expected)| {
            let call = tool("bash", serde_json::json!({ "command": command }));
            let actual = trusted_bypass(&call, &config);
            (actual != *expected)
                .then(|| format!("trusted_bypass({command:?}) = {actual}, expected {expected}"))
        })
        .collect();
    assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
}

#[test]
fn trusted_bypass_applies_wrapper_match_name_and_keeps_empty_safe_list_untrusted() {
    // Course correction (Antinomy #003 Bug #2): `review_policy` now uses
    // `wrapper_match_name(&provider, &name)` consistently with heuristics,
    // allocations, and stage exclusions so `mcp:<server>:<wrapper>` resolves
    // wrapped commands instead of falling through to non-shell path scanning.
    let mut config = review_config();
    config.safe_bash_commands = vec!["ls".into()];
    let mut mcp_safe = tool("srv:shell", serde_json::json!({ "command": "ls -la" }));
    mcp_safe.provider = "mcp:srv".into();
    assert!(trusted_bypass(&mcp_safe, &config));

    let mut mcp_compound = tool(
        "srv:shell",
        serde_json::json!({ "command": "ls -la; rm -rf /" }),
    );
    mcp_compound.provider = "mcp:srv".into();
    assert!(!trusted_bypass(&mcp_compound, &config));

    // Non-MCP provider with colon name is never stripped as a wrapper.
    let non_mcp = tool("srv:shell", serde_json::json!({ "command": "ls" }));
    assert!(!trusted_bypass(&non_mcp, &config));

    // MCP bash wrapper carrying a trusted `cwd` plus an untrusted command MUST
    // NOT fall through to `collect_path_values` and falsely become trusted!
    config.safe_bash_commands.clear();
    config.trusted_directories = vec!["/srv/workspace/project".into()];
    let mut mcp_bash = tool(
        "srv:bash",
        serde_json::json!({
            "command": "rm /etc/passwd",
            "cwd": "/srv/workspace/project"
        }),
    );
    mcp_bash.provider = "mcp:srv".into();
    assert!(!trusted_bypass(&mcp_bash, &config));

    // A license-stripped configuration has an empty safe list.
    config.trusted_directories.clear();
    config.safe_bash_commands = Vec::new();
    assert!(!trusted_bypass(
        &tool("bash", serde_json::json!({ "command": "ls" })),
        &config
    ));
}

#[test]
fn trusted_directories_fails_closed_on_mixed_relative_tilde_var_and_redirects() {
    use mw_core::review_policy::{TrustRoot, trusted_bypass_with_root};
    use std::path::Path;

    let mut config = review_config();
    config.trusted_directories = vec!["/srv/trusted".into()];
    config.wrapper_runtime.workspace_root = "/srv/trusted".into();

    // Pure absolute paths inside trusted_directories remain trusted (including
    // safe non-path `=` options and absolute `=` path targets inside trusted dir).
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "rm -f /srv/trusted/a.tmp"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "cat /srv/trusted/a /srv/trusted/b"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "cp --target-directory=/srv/trusted/dest /srv/trusted/a"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "ls --color=never /srv/trusted/a"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "rm -rf /srv/trusted/tmp"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "ls -la /srv/trusted"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool(
            "bash",
            serde_json::json!({"command": "head -n10 /srv/trusted/f.txt"})
        ),
        &config,
    ));
    assert!(trusted_bypass(
        &tool("bash", serde_json::json!({"command": "ls -1 /srv/trusted"})),
        &config,
    ));

    // Mixed absolute + relative, tilde, $VAR, command sub, `cd`, `..`, redirects,
    // bare-relative `--flag=<rel>` options, attached short path options, and
    // versioned interpreters -> FAIL CLOSED!
    for bad in [
        "rm /srv/trusted/ok ../secret",
        "rm /srv/trusted/ok ./secret",
        "rm /srv/trusted/ok secret.txt",
        "rm /srv/trusted/ok ~/secret",
        "rm /srv/trusted/ok $SECRET",
        "rm /srv/trusted/ok $(echo /etc/passwd)",
        "rm /srv/trusted/ok `echo /etc/passwd`",
        "rm /srv/trusted/../etc/passwd",
        "cd /etc && rm /srv/trusted/ok",
        "cat /srv/trusted/ok > ../leak.txt",
        "cat /srv/trusted/ok > leak.txt",
        "cat /srv/trusted/ok > $OUT",
        "bash /srv/trusted/script.sh",
        "cp --target-directory=outside /srv/trusted/secret.txt",
        "mv --target-directory=outside /srv/trusted/ok",
        "sort --output=leak.txt /srv/trusted/secret.txt",
        "tar --directory=outside -cf /srv/trusted/out.tar /srv/trusted/ok",
        "cp --target-directory=/etc /srv/trusted/secret.txt",
        "cp -toutside /srv/trusted/secret.txt",
        "sort -oleak.txt /srv/trusted/secret.txt",
        "tar -Coutside -cf /srv/trusted/out.tar /srv/trusted/ok",
        "tar -cfleak.tar /srv/trusted/secret",
        "tar -czfleak.tgz /srv/trusted/secret",
        "tar -cfleak /srv/trusted/secret",
        "cp -rtoutside /srv/trusted/dir",
        "mv -vtoutside /srv/trusted/dir",
        "sed -fpwn.sed /srv/trusted/ok",
        "grep -fsecret /srv/trusted/ok",
        "rg -fsecret /srv/trusted/ok",
        "ln -toutside /srv/trusted/ok",
        "patch -opwn /srv/trusted/ok",
        "curl -Kcfg /srv/trusted/ok",
        "wget -iurls /srv/trusted/ok",
        "python3.12 /srv/trusted/evil.py",
        "pypy3 /srv/trusted/evil.py",
        "/usr/bin/python3.14t /srv/trusted/evil.py",
        "ruby3.3 /srv/trusted/evil.rb",
        "perl5.38 /srv/trusted/evil.pl",
        "node20 /srv/trusted/evil.js",
        "php8.3 /srv/trusted/evil.php",
    ] {
        assert!(
            !trusted_bypass(&tool("bash", serde_json::json!({"command": bad})), &config),
            "expected trusted_bypass == false for {bad:?}"
        );
    }

    // Non-shell relative path binds to call-scoped TrustRoot::Known, NOT static workspace_root!
    let rel_write = tool("write_file", serde_json::json!({"path": "notes.txt"}));
    assert!(trusted_bypass_with_root(
        &rel_write,
        &config,
        TrustRoot::Known(Path::new("/srv/trusted")),
    ));
    assert!(!trusted_bypass_with_root(
        &rel_write,
        &config,
        TrustRoot::Known(Path::new("/srv/untrusted")),
    ));
    assert!(!trusted_bypass_with_root(
        &rel_write,
        &config,
        TrustRoot::Unknown,
    ));
    // Traversal / tilde / $VAR in non-shell paths always fail closed.
    for bad_path in [
        "../secret",
        "~/secret",
        "$HOME/secret",
        "/srv/trusted/../etc",
    ] {
        assert!(
            !trusted_bypass_with_root(
                &tool("write_file", serde_json::json!({"path": bad_path})),
                &config,
                TrustRoot::Known(Path::new("/srv/trusted")),
            ),
            "expected non-shell path {bad_path:?} to fail closed"
        );
    }
}
