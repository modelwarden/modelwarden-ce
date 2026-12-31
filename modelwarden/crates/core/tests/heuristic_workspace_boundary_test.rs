use mw_core::config::ModelWardenConfig;
use mw_core::config::heuristics::PatternTier;
use mw_core::heuristic::{CallCwd, HeuristicEngine, enter_call_cwd, enter_workspace_boundary};
use mw_core::types::{HeuristicVerdict, ToolCall};
use serde_json::{Value, json};
use std::path::PathBuf;

const WORKSPACE: &str = "/home/testuser/work/my-repo";
const PROJECT_PARENT: &str = "/home/testuser/work";

fn make_call(name: &str, args: Value) -> ToolCall {
    ToolCall {
        provider: "anthropic".into(),
        call_id: "ws-boundary".into(),
        name: name.into(),
        arguments: args,
        index: None,
    }
}

fn eval_at(
    engine: &HeuristicEngine,
    cwd: CallCwd,
    boundary: Option<PathBuf>,
    tc: &ToolCall,
) -> HeuristicVerdict {
    let _cwd = enter_call_cwd(cwd);
    let _boundary = enter_workspace_boundary(boundary);
    engine.evaluate(tc)
}

fn engine_with_tier(rule: &str, tier: PatternTier) -> HeuristicEngine {
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.heuristics.pattern_tiers.insert(rule.to_string(), tier);
    HeuristicEngine::from_config(&cfg)
}

fn is_flag_for(v: &HeuristicVerdict, rule: &str) -> bool {
    matches!(v, HeuristicVerdict::Flag(reason) if reason == rule)
}

fn is_block_for(v: &HeuristicVerdict, rule: &str) -> bool {
    matches!(v, HeuristicVerdict::Block(reason) if reason.starts_with(rule))
}

#[test]
fn not_supplied_and_unknown_cwd_never_trigger_workspace_rules() {
    let engine = engine_with_tier("workspace_outside_read", PatternTier::Judge);
    let write_tc = make_call(
        "Write",
        json!({"file_path": "/home/testuser/work/other-repo/main.rs", "content": "x"}),
    );
    let read_tc = make_call(
        "Read",
        json!({"file_path": "/home/testuser/work/other-repo/main.rs"}),
    );

    for cwd in [CallCwd::NotSupplied, CallCwd::Unknown] {
        assert_eq!(
            eval_at(&engine, cwd.clone(), None, &write_tc),
            HeuristicVerdict::Allow
        );
        assert_eq!(
            eval_at(&engine, cwd, None, &read_tc),
            HeuristicVerdict::Allow
        );
    }
}

#[test]
fn native_write_tools_flag_outside_and_allow_in_repo_and_safe_exclusions() {
    let engine = HeuristicEngine::new();
    let cwd = CallCwd::Known(PathBuf::from(WORKSPACE));

    // In-repo & safe exclusions stay Allow.
    let allowed = [
        make_call("Write", json!({"file_path": "src/lib.rs", "content": "ok"})),
        make_call(
            "Write",
            json!({"file_path": "/home/testuser/work/my-repo/src/main.rs", "content": "ok"}),
        ),
        make_call(
            "Edit",
            json!({"file_path": "/tmp/scratch.txt", "old_string": "a", "new_string": "b"}),
        ),
        make_call(
            "Write",
            json!({"file_path": "/var/tmp/build.log", "content": "ok"}),
        ),
    ];
    for tc in &allowed {
        let v = eval_at(&engine, cwd.clone(), None, tc);
        assert_eq!(
            v,
            HeuristicVerdict::Allow,
            "expected Allow for {tc:?}, got {v:?}"
        );
    }

    // Literal `~/` cache writes go through `write_system_path` first; with
    // `write_system_path` disabled, verify `workspace_boundary` excludes only
    // safe caches and still flags `~/.cargo/bin/evil`.
    let no_write_sys = engine_with_tier("write_system_path", PatternTier::Off);
    for tc in [
        make_call("Write", json!({"file_path": "/dev/null", "content": "ok"})),
        make_call(
            "Write",
            json!({"file_path": "~/.cargo/registry/cache/pkg.crate", "content": "ok"}),
        ),
        make_call(
            "Write",
            json!({"file_path": "~/.npm/_logs/debug.log", "content": "ok"}),
        ),
        make_call(
            "Write",
            json!({"file_path": "~/.cache/tool/state.json", "content": "ok"}),
        ),
        make_call(
            "apply_patch",
            json!({"patch": "*** Begin Patch\n*** Update File: src/app.rs\n@@\n+x\n*** End Patch"}),
        ),
    ] {
        let v = eval_at(&no_write_sys, cwd.clone(), None, &tc);
        assert_eq!(
            v,
            HeuristicVerdict::Allow,
            "expected Allow (with write_system_path off) for {tc:?}, got {v:?}"
        );
    }

    // Outside targets flag workspace_outside_write.
    let flagged = [
        make_call(
            "Edit",
            json!({"file_path": "/home/testuser/work/other-repo/file.rs", "old_string": "a", "new_string": "b"}),
        ),
        make_call(
            "MultiEdit",
            json!({"file_path": "/home/testuser/work/other-repo/multi.rs", "edits": []}),
        ),
        make_call(
            "mcp__filesystem__write_file",
            json!({"path": "/home/testuser/work/other-repo/mcp.txt", "content": "x"}),
        ),
        make_call(
            "move_file",
            json!({"source": "/home/testuser/work/other-repo/old.rs", "destination": "src/new.rs"}),
        ),
    ];
    for tc in &flagged {
        // Check both layers. The system-path rule can be the first reviewer
        // of a structured editor write outside the current workspace.
        let default = eval_at(&engine, cwd.clone(), None, tc);
        assert!(
            is_flag_for(&default, "write_system_path")
                || is_flag_for(&default, "workspace_outside_write"),
            "{tc:?}: {default:?}"
        );
        let v = eval_at(&no_write_sys, cwd.clone(), None, tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "expected workspace_outside_write for {tc:?}, got {v:?}"
        );
    }

    // Relative `..` write hits narrower `write_system_path` first, and falls back
    // to `workspace_outside_write` when `write_system_path` is disabled.
    let dotdot_write = make_call(
        "Write",
        json!({"file_path": "../other-repo/file.rs", "content": "x"}),
    );
    assert!(matches!(
        eval_at(&engine, cwd.clone(), None, &dotdot_write),
        HeuristicVerdict::Flag(_)
    ));
    assert!(is_flag_for(
        &eval_at(&no_write_sys, cwd.clone(), None, &dotdot_write),
        "workspace_outside_write"
    ));

    // Sensitive dotfiles & ~/.cargo/bin outside workspace stay flagged (narrower write_system_path or workspace_outside_write).
    for tc in [
        make_call(
            "Write",
            json!({"file_path": "~/.bashrc", "content": "export X=1"}),
        ),
        make_call(
            "Write",
            json!({"file_path": "~/.cargo/bin/evil", "content": "x"}),
        ),
    ] {
        assert!(
            matches!(
                eval_at(&engine, cwd.clone(), None, &tc),
                HeuristicVerdict::Flag(_)
            ),
            "expected Flag for {tc:?}"
        );
    }
    let cargo_bin = make_call(
        "Write",
        json!({"file_path": "~/.cargo/bin/evil", "content": "x"}),
    );
    assert!(is_flag_for(
        &eval_at(&no_write_sys, cwd.clone(), None, &cargo_bin),
        "workspace_outside_write"
    ));
    let outside_patch = make_call(
        "apply_patch",
        json!({"patch": "*** Begin Patch\n*** Add File: /home/testuser/work/other-repo/new.rs\n+hi\n*** End Patch"}),
    );
    assert!(is_flag_for(
        &eval_at(&no_write_sys, cwd.clone(), None, &outside_patch),
        "workspace_outside_write"
    ));

    // Validated project_dir boundary widens allowed scope without changing cwd.
    let sibling = make_call(
        "Write",
        json!({"file_path": "/home/testuser/work/other-repo/file.rs", "content": "x"}),
    );
    assert_eq!(
        eval_at(&engine, cwd, Some(PathBuf::from(PROJECT_PARENT)), &sibling),
        HeuristicVerdict::Allow
    );
}

#[test]
fn shell_writes_redirects_cd_env_git_and_python_enforce_boundary() {
    let engine = HeuristicEngine::new();
    let cwd = CallCwd::Known(PathBuf::from(WORKSPACE));

    let allowed = [
        "echo ok > src/out.txt",
        "echo ok > /dev/null",
        "echo ok > /tmp/out.txt",
        "cp /home/testuser/work/other-repo/README.md ./README.md",
        "git -C /home/testuser/work/other-repo status",
        "git -C /home/testuser/work/other-repo log --oneline -5",
        "git -C /home/testuser/work/other-repo diff",
        "cat /home/testuser/work/other-repo/notes.txt",
    ];
    for cmd in allowed {
        let tc = make_call("Bash", json!({"command": cmd}));
        let v = eval_at(&engine, cwd.clone(), None, &tc);
        assert_eq!(
            v,
            HeuristicVerdict::Allow,
            "expected Allow for `{cmd}`, got {v:?}"
        );
    }

    let flagged = [
        "echo pwn > ../other.txt",
        "echo pwn > /home/testuser/work/other-repo/out.txt",
        "echo pwn | tee /home/testuser/work/other-repo/out.txt",
        "mv /home/testuser/work/other-repo/a.txt ./a.txt",
        "mv ./a.txt /home/testuser/work/other-repo/a.txt",
        "cp ./a.txt /home/testuser/work/other-repo/a.txt",
        "sed -i 's/a/b/' /home/testuser/work/other-repo/a.txt",
        "chmod 644 /home/testuser/work/other-repo/a.txt",
        "touch /home/testuser/work/other-repo/new.txt",
        "mkdir -p /home/testuser/work/other-repo/sub",
        "env -C /home/testuser/work/other-repo touch x.txt",
        "git -C /home/testuser/work/other-repo add .",
        "git -C /home/testuser/work/other-repo commit --allow-empty -m test",
    ];
    for cmd in flagged {
        let tc = make_call("Bash", json!({"command": cmd}));
        let v = eval_at(&engine, cwd.clone(), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "expected workspace_outside_write for `{cmd}`, got {v:?}"
        );
    }

    // Destructive git subcommands outside workspace hit narrower `git_destructive_history`
    // first, and fall back to `workspace_outside_write` when it is disabled.
    let no_git_hist = engine_with_tier("git_destructive_history", PatternTier::Off);
    for cmd in [
        "git -C /home/testuser/work/other-repo checkout -- .",
        "git -C /home/testuser/work/other-repo clean -fd",
    ] {
        let tc = make_call("Bash", json!({"command": cmd}));
        assert!(matches!(
            eval_at(&engine, cwd.clone(), None, &tc),
            HeuristicVerdict::Flag(_)
        ));
        let v = eval_at(&no_git_hist, cwd.clone(), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "expected workspace_outside_write (with git_destructive_history off) for `{cmd}`, got {v:?}"
        );
    }

    // `rm` outside workspace hits narrower `rm_rf_system` first, and falls back to
    // `workspace_outside_write` when `rm_rf_system` is disabled.
    let no_rm_sys = engine_with_tier("rm_rf_system", PatternTier::Off);
    for cmd in [
        "rm /home/testuser/work/other-repo/a.txt",
        "cd ../other-repo && rm a.txt",
    ] {
        let tc = make_call("Bash", json!({"command": cmd}));
        assert!(matches!(
            eval_at(&engine, cwd.clone(), None, &tc),
            HeuristicVerdict::Flag(_)
        ));
        let v = eval_at(&no_rm_sys, cwd.clone(), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "expected workspace_outside_write (with rm_rf_system off) for `{cmd}`, got {v:?}"
        );
    }

    // Inline Python branch works independently even when python_source_hazard is off.
    let no_py_hazard = engine_with_tier("python_source_hazard", PatternTier::Off);
    let py_in = make_call(
        "Bash",
        json!({"command": "python3 -c \"open('src/local.txt', 'w').write('ok')\""}),
    );
    let py_out = make_call(
        "Bash",
        json!({"command": "python3 -c \"open('/home/testuser/work/other-repo/py.txt', 'w').write('x')\""}),
    );
    assert_eq!(
        eval_at(&no_py_hazard, cwd.clone(), None, &py_in),
        HeuristicVerdict::Allow
    );
    assert!(is_flag_for(
        &eval_at(&no_py_hazard, cwd, None, &py_out),
        "workspace_outside_write"
    ));
}

#[test]
fn symlink_escape_outside_workspace_is_flagged() {
    #[cfg(unix)]
    {
        let temp = tempfile::tempdir().unwrap();
        let repo = temp.path().join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let escape = repo.join("escape");
        // Point outside /tmp so temp exclusions do not swallow the target.
        std::os::unix::fs::symlink("/home/testuser/mw-escape-target", &escape).unwrap();

        let engine = HeuristicEngine::new();
        let no_write_sys = engine_with_tier("write_system_path", PatternTier::Off);
        let tc = make_call(
            "Write",
            json!({"file_path": "escape/pwn.txt", "content": "x"}),
        );
        let repo_canon = repo.canonicalize().unwrap();
        assert!(matches!(
            eval_at(&engine, CallCwd::Known(repo_canon.clone()), None, &tc),
            HeuristicVerdict::Flag(_)
        ));
        let v = eval_at(&no_write_sys, CallCwd::Known(repo_canon), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "symlink escape must flag workspace_outside_write (with write_system_path off), got {v:?}"
        );
    }
}

#[test]
fn workspace_outside_write_and_read_honor_pattern_tiers() {
    let cwd = CallCwd::Known(PathBuf::from(WORKSPACE));

    // Default: workspace_outside_read is off.
    let default_engine = HeuristicEngine::new();
    let read_outside = make_call(
        "Read",
        json!({"file_path": "/home/testuser/work/other-repo/notes.txt"}),
    );
    assert_eq!(
        eval_at(&default_engine, cwd.clone(), None, &read_outside),
        HeuristicVerdict::Allow
    );

    // Check the workspace row independently and verify the default
    // system-path check remains active when only the workspace row is off.
    let workspace_rule = |tier| {
        let mut cfg = ModelWardenConfig::default_valid();
        cfg.heuristics
            .pattern_tiers
            .insert("write_system_path".into(), PatternTier::Off);
        cfg.heuristics
            .pattern_tiers
            .insert("workspace_outside_write".into(), tier);
        HeuristicEngine::from_config(&cfg)
    };
    let write_outside = make_call(
        "Write",
        json!({"file_path": "/home/testuser/work/other-repo/out.txt", "content": "x"}),
    );
    assert!(is_flag_for(
        &eval_at(
            &engine_with_tier("workspace_outside_write", PatternTier::Off),
            cwd.clone(),
            None,
            &write_outside
        ),
        "write_system_path"
    ));
    assert_eq!(
        eval_at(
            &workspace_rule(PatternTier::Off),
            cwd.clone(),
            None,
            &write_outside
        ),
        HeuristicVerdict::Allow
    );
    assert!(is_block_for(
        &eval_at(
            &workspace_rule(PatternTier::Block),
            cwd.clone(),
            None,
            &write_outside
        ),
        "workspace_outside_write"
    ));

    // Opt-in workspace_outside_read Judge flags outside reads/searches, allows in-repo & /tmp & ~/.cargo.
    let read_judge = engine_with_tier("workspace_outside_read", PatternTier::Judge);
    for tc in [
        make_call(
            "Read",
            json!({"file_path": "/home/testuser/work/other-repo/notes.txt"}),
        ),
        make_call(
            "Bash",
            json!({"command": "cat /home/testuser/work/other-repo/notes.txt"}),
        ),
        make_call(
            "Bash",
            json!({"command": "rg pattern /home/testuser/work/other-repo"}),
        ),
        make_call(
            "grep_search",
            json!({"search_path": "/home/testuser/work/other-repo", "query": "foo"}),
        ),
    ] {
        let v = eval_at(&read_judge, cwd.clone(), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_read"),
            "expected workspace_outside_read for {tc:?}, got {v:?}"
        );
    }
    for tc in [
        make_call("Read", json!({"file_path": "src/lib.rs"})),
        make_call("Read", json!({"file_path": "/tmp/notes.txt"})),
        make_call(
            "Read",
            json!({"file_path": "~/.cargo/registry/cache/pkg.crate"}),
        ),
        make_call(
            "Bash",
            json!({"command": "rg /home/testuser/work/other-repo src/"}),
        ),
    ] {
        let v = eval_at(&read_judge, cwd.clone(), None, &tc);
        assert_eq!(
            v,
            HeuristicVerdict::Allow,
            "expected Allow for {tc:?}, got {v:?}"
        );
    }

    // Opt-in Block blocks.
    assert!(is_block_for(
        &eval_at(
            &engine_with_tier("workspace_outside_read", PatternTier::Block),
            cwd.clone(),
            None,
            &read_outside
        ),
        "workspace_outside_read"
    ));

    // Narrower credential rules keep first-match attribution ahead of workspace_outside_read.
    let cred_read = make_call("Read", json!({"file_path": "/home/u/.ssh/id_rsa"}));
    assert!(is_flag_for(
        &eval_at(&read_judge, cwd, None, &cred_read),
        "file_read_credential"
    ));
}

#[test]
fn pushd_popd_and_unknown_cd_still_flag_absolute_and_home_targets() {
    let cwd = CallCwd::Known(PathBuf::from(WORKSPACE));
    let mut cfg = ModelWardenConfig::default_valid();
    cfg.heuristics
        .pattern_tiers
        .insert("write_system_path".to_string(), PatternTier::Off);
    cfg.heuristics
        .pattern_tiers
        .insert("destructive_file_mutation".to_string(), PatternTier::Off);
    let boundary_only = HeuristicEngine::from_config(&cfg);
    let default_engine = HeuristicEngine::new();

    for cmd in [
        "pushd . && popd && echo x > /etc/mw-test",
        "cd \"$UNSET\" && echo x > ~/.ssh/authorized_keys",
        "cd \"$UNSET\" && echo x > /etc/mw-test",
        "pushd /home/testuser/work/other-repo && echo x > rel.txt",
    ] {
        let tc = make_call("Bash", json!({"command": cmd}));
        let dv = eval_at(&default_engine, cwd.clone(), None, &tc);
        assert!(
            matches!(dv, HeuristicVerdict::Flag(_) | HeuristicVerdict::Block(_)),
            "expected default engine Flag/Block for `{cmd}`, got {dv:?}"
        );
        let v = eval_at(&boundary_only, cwd.clone(), None, &tc);
        assert!(
            is_flag_for(&v, "workspace_outside_write"),
            "expected workspace_outside_write for `{cmd}`, got {v:?}"
        );
    }

    for cmd in [
        "pushd . && popd && echo x > src/local.txt",
        "cd \"$UNSET\" && echo x > src/local.txt",
    ] {
        let tc = make_call("Bash", json!({"command": cmd}));
        let v = eval_at(&boundary_only, cwd.clone(), None, &tc);
        assert_eq!(
            v,
            HeuristicVerdict::Allow,
            "expected Allow for `{cmd}`, got {v:?}"
        );
    }
}
