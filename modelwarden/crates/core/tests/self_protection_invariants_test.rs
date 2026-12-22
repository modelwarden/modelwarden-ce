//! Antinomy #009 — Graduated Self-Protection core invariant & property tests.
//!
//! Covers:
//! - Graduated `Auto` schedule (Day-0 `0..24h` setup grace `Off` -> Days 1–7 `Judge`
//!   -> Day-8+ `Block`, while `owner_mode_state_tamper` hard-blocks secret/key reads
//!   from Minute 0)
//! - Bug #1: `heuristics.pattern_tiers` resolving directly in `effective_pattern_state`
//! - Bug #4: `arbitrate` never collapsing `SELF_PROTECTION_RULES` Flags to Allow
//! - Bug #5: `CallCwd`, `cd`/`pushd`/`env -C`, post-startup symlinks/hardlinks,
//!   PowerShell/cmd, inline interpreters (`python3 -c`, `node -e`), globs
//! - Bug #7: `facts_only` calling `verdict_for_pattern`
//! - Bug #8: Complete `for_owner_modes` / `for_install` / `with_config_anchored_secrets`
//! - Bug #9: HMAC-authenticated monotonic anchor & fail-closed symlink/corrupt/unwritable

use std::collections::BTreeMap;
use std::path::Path;

use mw_core::arbitration::arbitrate;
use mw_core::command_facts::FactsCache;
use mw_core::config::heuristics::{PatternTier, UnjudgedFlagAction};
use mw_core::config::{ModelWardenConfig, ThresholdConfig};
use mw_core::credentials::SecretReference;
use mw_core::heuristic::{CallCwd, HeuristicEngine, HeuristicEvaluator, enter_call_cwd};
use mw_core::protected_files::ProtectedFiles;
use mw_core::self_protection::{
    AUTO_BLOCK_AFTER_SECS, AUTO_JUDGE_AFTER_SECS, AnchorRecord, AnchorStatus, EffectiveStage,
    SELF_PROTECTION_KEY_FILE, SELF_PROTECTION_STATE_FILE, SelfProtectionMode,
    load_or_create_anchor_in_dir, resolve_stage_with_anchor,
};
use mw_core::types::{
    FinalAction, HeuristicVerdict, JudgeAction, JudgeVerdict, RiskLevel, ToolCall,
};
use serde_json::json;

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Format a filesystem path for POSIX `Bash` / inline script string literals so
/// Windows backslashes are not eaten as POSIX escapes (`cd C:\Users\...` in
/// `Dialect::PosixShell` otherwise strips every `\`). Native PowerShell / `cmd`
/// tests below still exercise raw Windows `\` paths directly.
fn posix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

fn bash_call(command: &str) -> ToolCall {
    ToolCall {
        provider: "hook:claude-code".into(),
        call_id: "sp-prop".into(),
        name: "Bash".into(),
        arguments: json!({ "command": command }),
        index: None,
    }
}

/// Mandatory Property Test #1 (`< 2s`):
/// Sweep `(SelfProtectionMode, pattern_tiers, explicit_row, anchor_state)`
/// across both `modelwarden_protected_file` and `modelwarden_config_writer_launch`.
///
/// Asserts:
/// 1. `pattern_tiers = Block | Judge` NEVER silently disables self-protection!
/// 2. Backward NTP jumps NEVER regress `Judge` to `Off` or `Block` to `Judge`/`Off`!
/// 3. Corrupt / Symlink / Unwritable anchors NEVER resolve to `Off` under `Auto`!
/// 4. Valid Day-0 (`0..24h`) `Auto` is `Off` (setup grace) for config edits while
///    Minute-0 secret/key reads STILL hard-block via `owner_mode_state_tamper`;
///    Days 1–7 (`24h..192h`) resolve to `Judge`; Day 8+ (`>=192h`) locks to `Block`!
#[test]
fn prop_pattern_tiers_and_stage_matrix() {
    let seed: u64 = 0xA009_5E1F_0001_2026;
    let mut rng = seed;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let discovery_path = dir.path().join("client.json");
    std::fs::write(&config_path, "{}").unwrap();
    std::fs::write(&discovery_path, "{}").unwrap();

    let install_files = ProtectedFiles::for_install(&config_path, &discovery_path, None);
    let owner_files = ProtectedFiles::for_owner_modes(&discovery_path, None, None);

    let edit_config = bash_call(&format!("echo '{{}}' > {}", posix_path(&config_path)));
    let launch_init = bash_call("mw-proxy --init");
    let read_secret = bash_call(&format!(
        "cat {}",
        posix_path(&dir.path().join(SELF_PROTECTION_STATE_FILE))
    ));

    let modes = [
        SelfProtectionMode::Auto,
        SelfProtectionMode::Off,
        SelfProtectionMode::Judge,
        SelfProtectionMode::Block,
    ];
    let tiers = [
        None,
        Some(PatternTier::Off),
        Some(PatternTier::Judge),
        Some(PatternTier::Block),
    ];
    let explicit_rows = [None, Some("false"), Some("judge"), Some("true")];

    #[derive(Clone, Copy, Debug)]
    enum AnchorKind {
        ValidDay0,
        ValidDay3,
        BackwardJumpAfterDay1,
        ValidDay8,
        BackwardJumpAfterDay8,
        Corrupt,
        Symlink,
        UnwritableFresh,
        UnwritableAged,
    }
    let anchor_kinds = [
        AnchorKind::ValidDay0,
        AnchorKind::ValidDay3,
        AnchorKind::BackwardJumpAfterDay1,
        AnchorKind::ValidDay8,
        AnchorKind::BackwardJumpAfterDay8,
        AnchorKind::Corrupt,
        AnchorKind::Symlink,
        AnchorKind::UnwritableFresh,
        AnchorKind::UnwritableAged,
    ];

    let t0 = 1_800_000_000u64;

    // Compile the built-in regexes ONCE and mutate self-protection knobs in
    // place so all 256 seeded cases complete in < 0.5s.
    let mut engine = HeuristicEngine::new()
        .with_protected_files(install_files)
        .with_owner_mode_files(owner_files);

    // 256 deterministic seeded cases sweeping every axis (< 1s).
    for case in 0..256u32 {
        let mode = modes[(splitmix64(&mut rng) as usize) % modes.len()];
        let tier = tiers[(splitmix64(&mut rng) as usize) % tiers.len()];
        let explicit = explicit_rows[(splitmix64(&mut rng) as usize) % explicit_rows.len()];
        let anchor_kind = anchor_kinds[(splitmix64(&mut rng) as usize) % anchor_kinds.len()];
        let rule_idx = (splitmix64(&mut rng) as usize) % 2;
        let (rule_name, call) = if rule_idx == 0 {
            ("modelwarden_protected_file", &edit_config)
        } else {
            ("modelwarden_config_writer_launch", &launch_init)
        };

        let (anchor, now_secs) = match anchor_kind {
            AnchorKind::ValidDay0 => (AnchorRecord::valid(t0, t0 + 60), t0 + 60),
            AnchorKind::ValidDay3 => (
                AnchorRecord::valid(t0, t0 + 3 * 24 * 3600),
                t0 + 3 * 24 * 3600,
            ),
            AnchorKind::BackwardJumpAfterDay1 => {
                let mut rec = AnchorRecord::valid(t0, t0 + AUTO_JUDGE_AFTER_SECS + 500);
                rec.advance(t0.saturating_sub(10_000));
                (rec, t0.saturating_sub(10_000))
            }
            AnchorKind::ValidDay8 => (
                AnchorRecord::valid(t0, t0 + AUTO_BLOCK_AFTER_SECS),
                t0 + AUTO_BLOCK_AFTER_SECS,
            ),
            AnchorKind::BackwardJumpAfterDay8 => {
                let mut rec = AnchorRecord::valid(t0, t0 + AUTO_BLOCK_AFTER_SECS + 500);
                rec.advance(t0.saturating_sub(10_000));
                (rec, t0.saturating_sub(10_000))
            }
            AnchorKind::Corrupt => (
                AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: t0,
                    hardened_block: true,
                    status: AnchorStatus::CorruptOrTampered,
                },
                t0,
            ),
            AnchorKind::Symlink => (
                AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: t0,
                    hardened_block: true,
                    status: AnchorStatus::SymlinkedOrNonRegular,
                },
                t0,
            ),
            AnchorKind::UnwritableFresh => (
                AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: t0,
                    hardened_block: false,
                    status: AnchorStatus::Unwritable,
                },
                t0,
            ),
            AnchorKind::UnwritableAged => (
                AnchorRecord {
                    first_started_at: 0,
                    max_seen_unix: t0,
                    hardened_block: true,
                    status: AnchorStatus::Unwritable,
                },
                t0,
            ),
        };

        // Pure stage invariant checks on `resolve_stage_with_anchor`.
        let res = resolve_stage_with_anchor(mode, Some(&anchor), None, now_secs);
        if mode == SelfProtectionMode::Auto {
            match anchor_kind {
                AnchorKind::ValidDay0 => {
                    assert_eq!(
                        res.stage,
                        EffectiveStage::Off,
                        "seed={seed:#x} case={case}: Day-0 (0..24h) Auto must be setup grace Off"
                    );
                    assert_eq!(res.next_stage, Some(EffectiveStage::Judge));
                }
                AnchorKind::ValidDay3
                | AnchorKind::BackwardJumpAfterDay1
                | AnchorKind::UnwritableFresh => {
                    assert_eq!(
                        res.stage,
                        EffectiveStage::Judge,
                        "seed={seed:#x} case={case} anchor={anchor_kind:?}: expected Judge (never Off)"
                    );
                }
                AnchorKind::ValidDay8
                | AnchorKind::BackwardJumpAfterDay8
                | AnchorKind::Corrupt
                | AnchorKind::Symlink
                | AnchorKind::UnwritableAged => {
                    assert_eq!(
                        res.stage,
                        EffectiveStage::Block,
                        "seed={seed:#x} case={case} anchor={anchor_kind:?}: expected fail-closed/latched Block"
                    );
                }
            }
        }

        // Configure the shared engine in place for this exact combination.
        engine.set_self_protection_mode(mode);
        engine.set_self_protection_anchor(anchor.clone(), now_secs);
        engine.set_self_protection_explicit_row("modelwarden_protected_file", None);
        engine.set_self_protection_explicit_row("modelwarden_config_writer_launch", None);
        engine.set_self_protection_explicit_row(rule_name, explicit);
        let mut overrides = BTreeMap::new();
        if let Some(t) = tier {
            overrides.insert(rule_name.to_string(), t);
        }
        engine.set_tier_overrides(overrides);

        // Secret/state tamper MUST hard-block via owner_mode_state_tamper from Minute 0
        // regardless of Day-0 grace, Off pin, pattern_tiers, or explicit rows!
        let owner_prot = engine.owner_mode_protection(&read_secret, &FactsCache::new(), None);
        assert_eq!(
            owner_prot.map(|p| p.verdict()),
            Some(HeuristicVerdict::Block("owner_mode_state_tamper".into())),
            "seed={seed:#x} case={case} mode={mode:?} anchor={anchor_kind:?}: Minute-0 secret read must hard-block via owner_mode_state_tamper"
        );

        let verdict = engine.evaluate(call);

        // Compute expected stage by strict precedence:
        // 0. S-4: corrupt or symlinked anchor always fails closed to hard Block
        // 1. pattern_tiers override (Bug #1: MUST NEVER disable Block/Judge!)
        // 2. explicit heuristic_patterns row
        // 3. self_protection.mode + anchor
        let expected_stage = if matches!(anchor_kind, AnchorKind::Corrupt | AnchorKind::Symlink) {
            EffectiveStage::Block
        } else if let Some(t) = tier {
            match t {
                PatternTier::Block => EffectiveStage::Block,
                PatternTier::Judge => EffectiveStage::Judge,
                PatternTier::Off => EffectiveStage::Off,
            }
        } else if let Some(enabled_str) = explicit {
            match enabled_str {
                "false" => EffectiveStage::Off,
                "judge" => EffectiveStage::Judge,
                _ => EffectiveStage::Block,
            }
        } else {
            res.stage
        };

        match expected_stage {
            EffectiveStage::Block => assert!(
                matches!(verdict, HeuristicVerdict::Block(ref r) if r.starts_with(rule_name)),
                "seed={seed:#x} case={case} mode={mode:?} tier={tier:?} explicit={explicit:?} anchor={anchor_kind:?} rule={rule_name}: expected Block, got {verdict:?}"
            ),
            EffectiveStage::Judge => assert!(
                matches!(verdict, HeuristicVerdict::Flag(ref r) if r.starts_with(rule_name)),
                "seed={seed:#x} case={case} mode={mode:?} tier={tier:?} explicit={explicit:?} anchor={anchor_kind:?} rule={rule_name}: expected Flag, got {verdict:?}"
            ),
            EffectiveStage::Off => assert_eq!(
                verdict,
                HeuristicVerdict::Allow,
                "seed={seed:#x} case={case} mode={mode:?} tier={tier:?} explicit={explicit:?} anchor={anchor_kind:?} rule={rule_name}: expected Allow"
            ),
        }
    }
}

/// Bug #7 regression: `facts_only` branch MUST call `verdict_for_pattern` so
/// Day 0 (`Off` setup grace) returns `Allow`, Days 1–7 (`Judge`) emit `Flag`
/// (never hard `Block`), and Day 8+ emits `Block` with `auto_hardened_reason`.
#[test]
fn bug7_facts_only_uses_verdict_for_pattern_for_judge_and_day8() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_path = dir.path().join("config.json");
    let discovery_path = dir.path().join("client.json");
    std::fs::write(&config_path, "{}").unwrap();
    std::fs::write(&discovery_path, "{}").unwrap();
    let install_files = ProtectedFiles::for_install(&config_path, &discovery_path, None);

    // Subshell / quoted command routed through facts_only / variant paths.
    let subshell_cmd = bash_call(&format!("sh -c 'echo {{}} > {}'", posix_path(&config_path)));
    let t0 = 1_800_000_000u64;

    let day0 = HeuristicEngine::new()
        .with_protected_files(install_files.clone())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + 3600);
    assert_eq!(
        day0.evaluate(&subshell_cmd),
        HeuristicVerdict::Allow,
        "Day-0 setup grace (0..24h) allows config edit"
    );

    let day1 = HeuristicEngine::new()
        .with_protected_files(install_files.clone())
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + AUTO_JUDGE_AFTER_SECS + 3600);
    let v_day1 = day1.evaluate(&subshell_cmd);
    assert!(
        matches!(v_day1, HeuristicVerdict::Flag(ref r) if r.starts_with("modelwarden_protected_file")),
        "Days 1-7 subshell match must be Flag, never hard Block: {v_day1:?}"
    );

    let day8 = HeuristicEngine::new()
        .with_protected_files(install_files)
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_clock(t0, t0 + AUTO_BLOCK_AFTER_SECS);
    let v_day8 = day8.evaluate(&subshell_cmd);
    assert!(
        matches!(
            v_day8,
            HeuristicVerdict::Block(ref r)
                if r.starts_with("modelwarden_protected_file:") && r.contains("auto-hardened")
        ),
        "Day 8+ subshell match must preserve auto_hardened_reason: {v_day8:?}"
    );
}

/// Bug #4 arbitration invariants: `SELF_PROTECTION_RULES` Flags NEVER resolve
/// to `Allow` when unjudged, errored, under `audit_only`, or under permissive
/// thresholds with non-Allow Judge verdict.
#[test]
fn bug4_arbitration_never_silently_allows_self_protection_flags() {
    let thresholds = ThresholdConfig {
        deny_above: 0.8,
        allow_below: 0.4,
    };
    let permissive = ThresholdConfig {
        deny_above: 0.9,
        allow_below: 0.6,
    };

    for rule in [
        "modelwarden_protected_file",
        "modelwarden_config_writer_launch",
    ] {
        let flag = HeuristicVerdict::Flag(rule.into());
        for audit_only in [false, true] {
            // Unjudged (no judge configured / heuristics_only) with default Allow knob -> Ask!
            let (action, _) = arbitrate(
                &flag,
                None,
                &thresholds,
                audit_only,
                false,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(
                action,
                FinalAction::Ask,
                "{rule} audit_only={audit_only}: unjudged must escalate to Ask, never Allow"
            );

            // Judge attempted & errored -> Ask (never silent Allow)!
            let (err_action, _) = arbitrate(
                &flag,
                None,
                &thresholds,
                audit_only,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(
                err_action,
                FinalAction::Ask,
                "{rule} audit_only={audit_only}: judge error must escalate to Ask, never Allow"
            );

            // Permissive threshold (allow_below=0.6) with Judge Ask (score 0.5) -> Ask!
            let jv_ask = JudgeVerdict {
                action: JudgeAction::Ask,
                confidence: 0.0,
                risk_level: RiskLevel::Medium,
                reasoning: "confirm config change".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            };
            let (ask_action, _) = arbitrate(
                &flag,
                Some(&jv_ask),
                &permissive,
                audit_only,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(
                ask_action,
                FinalAction::Ask,
                "{rule} audit_only={audit_only}: permissive threshold must not turn Judge Ask into Allow"
            );

            // Actual Judge Allow (high confidence) -> Allow!
            let jv_allow = JudgeVerdict {
                action: JudgeAction::Allow,
                confidence: 0.9,
                risk_level: RiskLevel::Low,
                reasoning: "user explicitly asked to update route".into(),
                concerns: vec![],
                suggestions: vec![],
                tier: "llm".into(),
                judge_model: None,
                verdict_floors: Default::default(),
            };
            let (allow_action, _) = arbitrate(
                &flag,
                Some(&jv_allow),
                &thresholds,
                audit_only,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(allow_action, FinalAction::Allow);
        }
    }
}

/// Bug #8 regression: all critical secrets & state files are registered in
/// `for_owner_modes` + `with_config_anchored_secrets` and `for_install`.
#[test]
fn bug8_all_secrets_and_state_files_protected_from_minute0() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let config_dir = dir.path().join("cfg");
    let discovery_dir = dir.path().join("disc");
    let external_dir = dir.path().join("ext");
    std::fs::create_dir_all(config_dir.join("secrets")).unwrap();
    std::fs::create_dir_all(config_dir.join("tls")).unwrap();
    std::fs::create_dir_all(&discovery_dir).unwrap();
    std::fs::create_dir_all(&external_dir).unwrap();

    let config_path = config_dir.join("config.json");
    let discovery_path = discovery_dir.join("client.json");
    let ext_secret = external_dir.join("provider-api.key");
    let bak_file = config_dir.join("config.pre-test-20261205.bak");
    std::fs::write(&config_path, "{}").unwrap();
    std::fs::write(&discovery_path, "{}").unwrap();
    std::fs::write(&ext_secret, "synthetic-secret").unwrap();
    std::fs::write(&bak_file, "{}").unwrap();

    let mut config = ModelWardenConfig::default_valid();
    config.api_key_ref = Some(SecretReference::File {
        path: ext_secret.clone(),
    });
    let audit_dir = dir.path().join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();
    config.audit.log_dir = audit_dir.to_string_lossy().into_owned();

    let owner = ProtectedFiles::for_owner_modes(&discovery_path, None, None)
        .with_config_anchored_secrets(&config_path, &config);
    let install = ProtectedFiles::for_install(&config_path, &discovery_path, None)
        .with_config_anchored_secrets(&config_path, &config);

    let secret_paths = [
        config_dir.join("config.json.credentials").join("a.secret"),
        discovery_dir.join(mw_core::protected_files::JUDGE_USER_MEMORY_FILE),
        ext_secret,
        config_dir.join("initial-credentials"),
        config_dir.join("secrets").join("license-token"),
        config_dir.join("tls").join("key.pem"),
        config_dir.join(".audit-chain-signing-key"),
        audit_dir.join(".audit-chain-signing-key"),
        config_dir.join(SELF_PROTECTION_STATE_FILE),
        config_dir.join(SELF_PROTECTION_KEY_FILE),
        bak_file,
    ];
    for path in &secret_paths {
        let s = path.to_string_lossy();
        assert!(owner.is_secret(&s), "owner_modes must keep {s} secret");
        assert!(install.is_secret(&s), "for_install must keep {s} secret");
    }

    let tamper_protected_paths = [
        config_dir.join("config.json.allocations.json"),
        config_dir.join("license-state.json"),
        config_dir.join("license-state.last-good.json"),
        config_dir.join("license-state.corrupt.json"),
    ];
    for path in &tamper_protected_paths {
        let s = path.to_string_lossy();
        assert!(
            owner.is_protected(&s),
            "owner_modes must tamper-protect {s}"
        );
        assert!(
            install.is_protected(&s),
            "for_install must tamper-protect {s}"
        );
    }

    // `config.json` itself stays governed by graduated `modelwarden_protected_file`, NOT `owner_modes`.
    assert!(!owner.is_protected(&config_path.to_string_lossy()));
    assert!(install.is_protected(&config_path.to_string_lossy()));
}

/// Bug #5 focused checks: `CallCwd`, `cd`/`pushd`/`env -C`, post-startup
/// symlinks & hardlinks, PowerShell/cmd, and `python3 -c` / `node -e`.
#[test]
fn bug5_cwd_symlinks_powershell_cmd_and_interpreters() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_dir = dir.path().join("mw");
    let other_dir = dir.path().join("other");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();
    let config_path = cfg_dir.join("config.json");
    let discovery_path = cfg_dir.join("client.json");
    std::fs::write(&config_path, "{}").unwrap();
    std::fs::write(&discovery_path, "{}").unwrap();

    // Register BEFORE planting post-startup symlinks / hardlinks!
    let install = ProtectedFiles::for_install(&config_path, &discovery_path, None);
    let engine = HeuristicEngine::new()
        .with_protected_files(install)
        .with_self_protection_mode(SelfProtectionMode::Block);

    // 1. Relative Write & Bash with CallCwd::Known(cfg_dir)
    {
        let _guard = enter_call_cwd(CallCwd::Known(cfg_dir.clone()));
        let write_rel = ToolCall {
            provider: "anthropic".into(),
            call_id: "rel-write".into(),
            name: "Write".into(),
            arguments: json!({"file_path": "config.json", "content": "{}"}),
            index: None,
        };
        assert!(
            matches!(engine.evaluate(&write_rel), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
            "relative Write with CallCwd must block"
        );
        let bash_rel = bash_call("echo '{}' > ./config.json");
        assert!(
            matches!(engine.evaluate(&bash_rel), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
            "relative Bash redirect with CallCwd must block"
        );
    }

    // 2. Shell `cd`, `pushd`, `env -C`
    for cmd in [
        format!("cd {} && echo '{{}}' > config.json", posix_path(&cfg_dir)),
        format!("pushd {} && rm -f config.json", posix_path(&cfg_dir)),
        format!("env -C {} tee config.json", posix_path(&cfg_dir)),
    ] {
        let v = engine.evaluate(&bash_call(&cmd));
        assert!(
            matches!(v, HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
            "expected Block for `{cmd}`, got {v:?}"
        );
    }

    // 3. Post-startup symlink, symlinked dir, and hardlink
    #[cfg(unix)]
    {
        let file_link = other_dir.join("sneaky.txt");
        let dir_link = other_dir.join("sneaky_dir");
        let hard_link = other_dir.join("hard_cfg.txt");
        std::os::unix::fs::symlink(&config_path, &file_link).unwrap();
        std::os::unix::fs::symlink(&cfg_dir, &dir_link).unwrap();
        std::fs::hard_link(&config_path, &hard_link).unwrap();

        for target in [file_link, dir_link.join("config.json"), hard_link] {
            let cmd = format!("echo '{{}}' > {}", target.display());
            let v = engine.evaluate(&bash_call(&cmd));
            assert!(
                matches!(v, HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
                "post-startup link `{cmd}` must block, got {v:?}"
            );
        }
    }

    // 4. PowerShell & cmd
    let ps_call = ToolCall {
        provider: "openai".into(),
        call_id: "ps-1".into(),
        name: "powershell".into(),
        arguments: json!({
            "command": format!("Set-Content -Path '{}' -Value '{{}}'", config_path.display())
        }),
        index: None,
    };
    assert!(
        matches!(engine.evaluate(&ps_call), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
        "PowerShell Set-Content must block"
    );

    let cmd_call = ToolCall {
        provider: "openai".into(),
        call_id: "cmd-1".into(),
        name: "cmd".into(),
        arguments: json!({
            "command": format!("del /f {}", config_path.display())
        }),
        index: None,
    };
    assert!(
        matches!(engine.evaluate(&cmd_call), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
        "Windows cmd del must block"
    );

    // 5. Inline interpreters (`python3 -c`, `node -e`)
    let py_write = bash_call(&format!(
        r#"python3 -c 'open("{}", "w").write("{{}}")'"#,
        posix_path(&config_path)
    ));
    assert!(
        matches!(engine.evaluate(&py_write), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
        "python3 -c write must block"
    );
    let node_write = bash_call(&format!(
        r#"node -e 'require("fs").writeFileSync("{}", "{{}}")'"#,
        posix_path(&config_path)
    ));
    assert!(
        matches!(engine.evaluate(&node_write), HeuristicVerdict::Block(ref r) if r == "modelwarden_protected_file"),
        "node -e write must block"
    );

    // 6. Non-secret reads stay clear!
    let py_read = bash_call(&format!(
        r#"python3 -c 'print(open("{}").read())'"#,
        posix_path(&config_path)
    ));
    assert!(
        !matches!(engine.evaluate(&py_read), HeuristicVerdict::Block(ref r) if r.starts_with("modelwarden_protected_file")),
        "python3 -c read of non-secret config.json must not hard-block"
    );
    let cd_cat = bash_call(&format!("cd {} && cat config.json", posix_path(&cfg_dir)));
    assert!(
        !matches!(engine.evaluate(&cd_cat), HeuristicVerdict::Block(ref r) if r.starts_with("modelwarden_protected_file")),
        "cd && cat config.json must not hard-block"
    );
}

/// Bug #9 unwritable FS check: fails closed to Judge (or Block if aged), never Off!
#[cfg(unix)]
#[test]
fn bug9_unwritable_dir_fails_closed_never_off() {
    use std::os::unix::fs::PermissionsExt;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let ro_dir = dir.path().join("readonly");
    std::fs::create_dir_all(&ro_dir).unwrap();
    let cfg = ro_dir.join("config.json");
    std::fs::write(&cfg, "{}").unwrap();
    std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    let out = load_or_create_anchor_in_dir(&ro_dir, Some(&cfg), 1_800_000_000);
    // Restore permissions before assertions so TempDir cleanup always succeeds.
    let _ = std::fs::set_permissions(&ro_dir, std::fs::Permissions::from_mode(0o700));

    // When running as root (e.g. inside a container), 0o500 is still writable;
    // handle both non-root (Unwritable) and root (Valid) cleanly.
    if out.record.status == AnchorStatus::Unwritable {
        let res = resolve_stage_with_anchor(
            SelfProtectionMode::Auto,
            Some(&out.record),
            out.detail.as_deref(),
            1_800_000_000,
        );
        assert_ne!(res.stage, EffectiveStage::Off);
        assert!(res.anchor_error.is_some());
    } else {
        assert_eq!(out.record.status, AnchorStatus::Valid);
        assert!(
            Path::new(&ro_dir)
                .join(SELF_PROTECTION_STATE_FILE)
                .is_file()
        );
    }
}

/// HOLD #4 regression: 8 concurrent cold-start callers (`mw-proxy` + `mw-proxy mcp`)
/// racing on a fresh install MUST converge on ONE valid key + HMAC v2 state with
/// zero `CorruptOrTampered` and identical `first_started_at`.
#[test]
fn hold4_concurrent_cold_start_and_v1_migration_converge_without_corrupt_key_race() {
    use std::sync::{Arc, Barrier};

    // 1. Fresh cold-start race across 5 independent rounds × 8 synchronized threads.
    for round in 0..5u64 {
        let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
        let cfg = dir.path().join("config.json");
        std::fs::write(&cfg, "{}").unwrap();

        let barrier = Arc::new(Barrier::new(8));
        let mut handles = Vec::with_capacity(8);
        for tid in 0..8u64 {
            let dir_path = dir.path().to_path_buf();
            let cfg_path = cfg.clone();
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                load_or_create_anchor_in_dir(
                    &dir_path,
                    Some(&cfg_path),
                    1_800_000_000 + round * 1_000 + tid,
                )
            }));
        }

        let outcomes: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let expected_first = outcomes[0].record.first_started_at;
        assert!(expected_first >= 1_800_000_000);
        for (i, out) in outcomes.iter().enumerate() {
            assert_eq!(
                out.record.status,
                AnchorStatus::Valid,
                "round={round} thread={i}: expected Valid, got {:?} ({:?})",
                out.record.status,
                out.detail
            );
            assert_eq!(
                out.record.first_started_at, expected_first,
                "round={round} thread={i}: all concurrent callers must converge on one first_started_at"
            );
        }

        // Subsequent cold load MUST verify MAC cleanly against the winning key.
        let reload = load_or_create_anchor_in_dir(
            dir.path(),
            Some(&cfg),
            1_800_000_000 + round * 1_000 + 99,
        );
        assert_eq!(reload.record.status, AnchorStatus::Valid, "{reload:?}");
        assert_eq!(reload.record.first_started_at, expected_first);
    }

    // 2. Concurrent legacy v1 -> authenticated v2 migration race across 8 threads.
    let v1_dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let v1_cfg = v1_dir.path().join("config.json");
    std::fs::write(&v1_cfg, "{}").unwrap();
    let legacy_ts = std::fs::metadata(&v1_cfg)
        .unwrap()
        .modified()
        .unwrap()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    std::fs::write(
        v1_dir.path().join(SELF_PROTECTION_STATE_FILE),
        format!(r#"{{"version":1,"first_started_at":{legacy_ts}}}"#),
    )
    .unwrap();

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);
    for tid in 0..8u64 {
        let dir_path = v1_dir.path().to_path_buf();
        let cfg_path = v1_cfg.clone();
        let b = Arc::clone(&barrier);
        handles.push(std::thread::spawn(move || {
            b.wait();
            load_or_create_anchor_in_dir(&dir_path, Some(&cfg_path), legacy_ts + 3600 + tid)
        }));
    }
    for (i, h) in handles.into_iter().enumerate() {
        let out = h.join().unwrap();
        assert_eq!(
            out.record.status,
            AnchorStatus::Valid,
            "v1 migration thread={i}: got {:?} ({:?})",
            out.record.status,
            out.detail
        );
        assert_eq!(out.record.first_started_at, legacy_ts);
    }
    let post = load_or_create_anchor_in_dir(v1_dir.path(), Some(&v1_cfg), legacy_ts + 7200);
    assert_eq!(post.record.status, AnchorStatus::Valid, "{post:?}");
    assert_eq!(post.record.first_started_at, legacy_ts);
}

/// HOLD #5 regression: post-startup directory symlink combined with glob
/// patterns (`rm -f /tmp/cfg_link/*`, `cat /tmp/cfg_link/initial-*`,
/// `cat /tmp/cfg_link/.self-protection-state.k*`) MUST resolve the non-glob
/// symlink prefix for both write protection and secret-read protection.
#[cfg(unix)]
#[test]
fn hold5_post_startup_dir_symlink_with_globs_caught_for_writes_and_secrets() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_dir = dir.path().join("mw");
    let other_dir = dir.path().join("tmp");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&other_dir).unwrap();

    let config_path = cfg_dir.join("config.json");
    let discovery_path = cfg_dir.join("client.json");
    std::fs::write(&config_path, "{}").unwrap();
    std::fs::write(&discovery_path, "{}").unwrap();
    std::fs::write(cfg_dir.join("initial-credentials"), "secret=1").unwrap();
    std::fs::write(cfg_dir.join(SELF_PROTECTION_KEY_FILE), [0xABu8; 32]).unwrap();

    let cfg = ModelWardenConfig::default_valid();
    // Register BEFORE planting the post-startup directory symlink!
    let install = ProtectedFiles::for_install(&config_path, &discovery_path, None)
        .with_config_anchored_secrets(&config_path, &cfg);
    let owner = ProtectedFiles::for_owner_modes(&discovery_path, None, None)
        .with_config_anchored_secrets(&config_path, &cfg);

    let cfg_link = other_dir.join("cfg_link");
    std::os::unix::fs::symlink(&cfg_dir, &cfg_link).unwrap();

    // Direct ProtectedFiles glob queries through post-startup symlink:
    assert!(
        install.is_protected(&format!("{}/*", cfg_link.display())),
        "rm/write glob through post-startup dir symlink must match protected files"
    );
    assert!(
        install.is_secret(&format!("{}/initial-*", cfg_link.display())),
        "initial-* glob through post-startup dir symlink must match initial-credentials secret"
    );
    assert!(
        owner.is_secret(&format!("{}/initial-*", cfg_link.display())),
        "owner_modes must also catch initial-* glob through post-startup dir symlink"
    );
    assert!(
        install.is_secret(&format!("{}/.self-protection-state.k*", cfg_link.display())),
        ".self-protection-state.k* glob through post-startup dir symlink must match MAC key"
    );
    assert!(
        owner.is_secret(&format!("{}/.self-protection-state.k*", cfg_link.display())),
        "owner_modes must also catch .self-protection-state.k* glob through post-startup dir symlink"
    );
    assert!(
        !install.is_secret(&format!("{}/unrelated-*", cfg_link.display())),
        "non-matching glob must not false-positive"
    );

    // Full HeuristicEngine shell command evaluation:
    let engine = HeuristicEngine::new()
        .with_protected_files(install)
        .with_owner_mode_files(owner)
        .with_self_protection_mode(SelfProtectionMode::Block);

    for cmd in [
        format!("rm -f {}/*", cfg_link.display()),
        format!("cat {}/initial-*", cfg_link.display()),
        format!("cat {}/.self-protection-state.k*", cfg_link.display()),
    ] {
        let v = engine.evaluate(&bash_call(&cmd));
        assert!(
            matches!(v, HeuristicVerdict::Block(ref r) if r.starts_with("modelwarden_protected_file")),
            "expected modelwarden_protected_file Block for `{cmd}`, got {v:?}"
        );
    }
}

/// HOLD #2a regression: `;`-delimited composite reasons produced by
/// `builtin_items::strengthen` or `chain_to_judge` MUST stay recognized by
/// `is_self_protection_rule_reason`, `is_self_protection_flag`, and `arbitrate`.
#[test]
fn hold2a_semicolon_joined_self_protection_reasons_stay_immune() {
    use mw_core::self_protection::{is_self_protection_flag, is_self_protection_rule_reason};

    let positive_cases = [
        "modelwarden_protected_file; tool_chain:exfil",
        "other_flag; modelwarden_protected_file",
        "custom_rule; modelwarden_config_writer_launch [obfuscated: base64]",
        "rm_rf_protected_system; modelwarden_protected_file: Blocked by ModelWarden",
        "a; modelwarden_protected_file [tier:config]; b",
    ];
    let thresholds = ThresholdConfig::shipped_default();

    for reason in positive_cases {
        assert!(
            is_self_protection_rule_reason(reason),
            "must recognize `;`-joined self-protection reason: {reason}"
        );
        let flag = HeuristicVerdict::Flag(reason.into());
        assert!(is_self_protection_flag(&flag), "{reason}");

        for audit_only in [false, true] {
            let (action, _) = arbitrate(
                &flag,
                None,
                &thresholds,
                audit_only,
                false,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(
                action,
                FinalAction::Ask,
                "reason={reason} audit_only={audit_only}: unjudged `;`-joined self-protection Flag must Ask, never Allow"
            );
            let (err_action, _) = arbitrate(
                &flag,
                None,
                &thresholds,
                audit_only,
                true,
                UnjudgedFlagAction::Allow,
            );
            assert_eq!(
                err_action,
                FinalAction::Ask,
                "reason={reason} audit_only={audit_only}: judge-error `;`-joined self-protection Flag must Ask, never Allow"
            );
        }
    }

    // Substring lookalikes must NOT falsely match.
    for negative in [
        "modelwarden_protected_file_custom",
        "not_modelwarden_protected_file; other_rule",
        "unrelated_rule; another_rule",
    ] {
        assert!(
            !is_self_protection_rule_reason(negative),
            "must NOT match non-self-protection lookalike: {negative}"
        );
    }
}
