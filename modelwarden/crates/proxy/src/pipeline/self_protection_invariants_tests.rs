//! Antinomy #009 — Pipeline, CWD/Symlink, ConfigWatcher, MCP Bootstrap, and
//! Live Day-8 Offline Derivation invariant & property tests.
#![cfg(unix)]

use std::sync::Arc;

use chrono::Utc;
use mw_core::allocations::{
    AllocationDraft, AllocationKind, AllocationLookupSnapshot, AllocationMutation, AllocationStore,
    AllocationVerdict,
};
use mw_core::arbitration::Arbitrator;
use mw_core::config::heuristics::UnjudgedFlagAction;
use mw_core::config::{AllocationsConfig, EnforcementLevel, ModelWardenConfig};
use mw_core::credentials::SecretReference;
use mw_core::heuristic::HeuristicEngine;
use mw_core::protected_files::ProtectedFiles;
use mw_core::self_protection::{
    AUTO_BLOCK_AFTER_SECS, AUTO_JUDGE_AFTER_SECS, SELF_PROTECTION_KEY_FILE,
    SELF_PROTECTION_STATE_FILE, SelfProtectionMode,
};
use mw_core::types::{FinalAction, JudgeAction, JudgeVerdict, RiskLevel, ToolCall};
use serde_json::json;

use super::{SafetyPipeline, detect_hard_self_protection};

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

struct ScriptedJudge {
    verdict: Option<JudgeVerdict>,
}

#[async_trait::async_trait]
impl crate::judge::JudgeEvaluator for ScriptedJudge {
    async fn evaluate(
        &self,
        _request: &crate::judge::JudgeRequest<'_>,
    ) -> crate::judge::JudgeEngineOutcome {
        crate::judge::JudgeEngineOutcome {
            verdict: self.verdict.clone(),
            salvage_source: None,
        }
    }
}

fn manual_allow_allocation(command: &str, pinned: bool) -> AllocationLookupSnapshot {
    let store = AllocationStore::new(AllocationsConfig {
        enabled: true,
        ..AllocationsConfig::default()
    })
    .unwrap();
    store
        .apply(
            0,
            AllocationMutation::AddManual(AllocationDraft {
                tool_name: "bash".into(),
                kind: AllocationKind::Exact,
                pattern: command.into(),
                verdict: AllocationVerdict::Allow,
                confidence: 100,
                risk_tier: 0,
                pinned,
                route_scope: None,
            }),
            Utc::now(),
        )
        .unwrap();
    store.lookup_snapshot()
}

struct SharedMutableEngine(Arc<std::sync::Mutex<HeuristicEngine>>);

impl mw_core::heuristic::HeuristicEvaluator for SharedMutableEngine {
    fn evaluate(&self, tool_call: &ToolCall) -> mw_core::types::HeuristicVerdict {
        self.0.lock().unwrap().evaluate(tool_call)
    }

    fn evaluate_with_facts(
        &self,
        tool_call: &ToolCall,
        facts: &mw_core::command_facts::FactsCache,
    ) -> mw_core::types::HeuristicVerdict {
        self.0.lock().unwrap().evaluate_with_facts(tool_call, facts)
    }

    fn owner_mode_protection(
        &self,
        tool_call: &ToolCall,
        facts: &mw_core::command_facts::FactsCache,
        cwd: Option<&std::path::Path>,
    ) -> Option<mw_core::heuristic::OwnerModeProtection> {
        self.0
            .lock()
            .unwrap()
            .owner_mode_protection(tool_call, facts, cwd)
    }

    fn self_protection_evaluation(
        &self,
        tool_call: &ToolCall,
        facts: &mw_core::command_facts::FactsCache,
    ) -> Option<mw_core::types::HeuristicVerdict> {
        self.0
            .lock()
            .unwrap()
            .self_protection_evaluation(tool_call, facts)
    }
}

/// Mandatory Property Test #2 (`< 2s`):
/// Sweep `(Stage, audit_only, enforcement ∈ {Deny, Warn}, heuristics_only,
/// empty_judge, judge_outcome, stage_exclusions, User/Pinned Allow allocations,
/// extension_verdict)`.
///
/// Asserts:
/// 1. Day-8+ `Block`, pinned `Block`, and Minute-0 `owner_mode_state_tamper`
///    ALWAYS end in `FinalAction::Deny(_)` — immune to `audit_only`,
///    `enforcement: warn`, `stage_exclusions`, `Allow` allocations, and `Allow`
///    extensions!
/// 2. Days 1–7 (`24h..192h`) `Judge` stage NEVER silently returns
///    `FinalAction::Allow` without an actual Judge `Allow` verdict!
/// 3. Day 0 (`0..24h`) setup grace keeps `modelwarden_protected_file` in `Off`
///    so initial config setup works without friction, while Minute-0 secret/key
///    reads (`owner_mode_state_tamper`) STILL hard-block!
#[tokio::test]
async fn prop_pipeline_self_protection_immunity() {
    let seed: u64 = 0xA009_5E1F_0002_2026;
    let mut rng = seed;

    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let disc_path = dir.path().join("client.json");
    std::fs::write(&cfg_path, "{}").unwrap();
    std::fs::write(&disc_path, "{}").unwrap();
    let audit_dir = dir.path().join("audit");
    std::fs::create_dir_all(&audit_dir).unwrap();

    let install_files = ProtectedFiles::for_install(&cfg_path, &disc_path, None);
    let owner_files = ProtectedFiles::for_owner_modes(&disc_path, None, None);

    let edit_cmd = format!("echo '{{}}' > {}", cfg_path.display());
    let init_cmd = "mw-proxy --init".to_string();
    let masked_rm_cmd = format!("rm -rf /etc {}", cfg_path.display());
    let tamper_cmd = format!(
        "cat {}",
        dir.path().join(SELF_PROTECTION_STATE_FILE).display()
    );

    #[derive(Clone, Copy, Debug)]
    enum StageCase {
        Day0OffConfig,
        Day1JudgeConfig,
        Day1JudgeInit,
        Day1MaskedByRmRfSystem,
        Day8BlockConfig,
        Day8BlockInit,
        Day8MaskedByRmRfSystem,
        PinnedBlockConfig,
        OwnerModeTamperDay0Auto,
        OwnerModeTamperPinnedOff,
    }
    let stage_cases = [
        StageCase::Day0OffConfig,
        StageCase::Day1JudgeConfig,
        StageCase::Day1JudgeInit,
        StageCase::Day1MaskedByRmRfSystem,
        StageCase::Day8BlockConfig,
        StageCase::Day8BlockInit,
        StageCase::Day8MaskedByRmRfSystem,
        StageCase::PinnedBlockConfig,
        StageCase::OwnerModeTamperDay0Auto,
        StageCase::OwnerModeTamperPinnedOff,
    ];

    #[derive(Clone, Copy, Debug)]
    enum JudgeCase {
        Error,
        AllowHigh,
        Ask,
        Deny,
    }
    let judge_cases = [
        JudgeCase::Error,
        JudgeCase::AllowHigh,
        JudgeCase::Ask,
        JudgeCase::Deny,
    ];

    let t0 = 1_800_000_000u64;

    // Compile ONE HeuristicEngine ONCE and mutate its self-protection mode/anchor
    // per case so all 160 seeded pipeline sweeps complete in < 1.5s.
    let shared_engine = Arc::new(std::sync::Mutex::new(
        HeuristicEngine::new()
            .with_protected_files(install_files)
            .with_owner_mode_files(owner_files),
    ));

    let day0_anchor = mw_core::self_protection::AnchorRecord::valid(t0, t0 + 60);
    let day1_anchor =
        mw_core::self_protection::AnchorRecord::valid(t0, t0 + AUTO_JUDGE_AFTER_SECS + 60);
    let day8_anchor =
        mw_core::self_protection::AnchorRecord::valid(t0, t0 + AUTO_BLOCK_AFTER_SECS + 10);

    for case in 0..160u32 {
        let stage_case = stage_cases[(splitmix64(&mut rng) as usize) % stage_cases.len()];
        let audit_only = (splitmix64(&mut rng) & 1) == 1;
        let warn_enforcement = (splitmix64(&mut rng) & 1) == 1;
        let heuristics_only = (splitmix64(&mut rng) & 1) == 1;
        let empty_judge = (splitmix64(&mut rng) & 1) == 1;
        let judge_case = judge_cases[(splitmix64(&mut rng) as usize) % judge_cases.len()];
        let exclude_heuristic = (splitmix64(&mut rng) & 1) == 1;
        let exclude_judge = (splitmix64(&mut rng) & 1) == 1;
        let denylist_bash = audit_only && ((splitmix64(&mut rng) & 3) == 0);
        let alloc_mode = (splitmix64(&mut rng) as usize) % 3; // 0=none, 1=user allow, 2=pinned allow

        let (mode, anchor, now_secs, cmd) = match stage_case {
            StageCase::Day0OffConfig => {
                (SelfProtectionMode::Auto, &day0_anchor, t0 + 60, &edit_cmd)
            }
            StageCase::Day1JudgeConfig => (
                SelfProtectionMode::Auto,
                &day1_anchor,
                t0 + AUTO_JUDGE_AFTER_SECS + 60,
                &edit_cmd,
            ),
            StageCase::Day1JudgeInit => (
                SelfProtectionMode::Auto,
                &day1_anchor,
                t0 + AUTO_JUDGE_AFTER_SECS + 60,
                &init_cmd,
            ),
            StageCase::Day1MaskedByRmRfSystem => (
                SelfProtectionMode::Auto,
                &day1_anchor,
                t0 + AUTO_JUDGE_AFTER_SECS + 60,
                &masked_rm_cmd,
            ),
            StageCase::Day8BlockConfig => (
                SelfProtectionMode::Auto,
                &day8_anchor,
                t0 + AUTO_BLOCK_AFTER_SECS + 10,
                &edit_cmd,
            ),
            StageCase::Day8BlockInit => (
                SelfProtectionMode::Auto,
                &day8_anchor,
                t0 + AUTO_BLOCK_AFTER_SECS + 10,
                &init_cmd,
            ),
            StageCase::Day8MaskedByRmRfSystem => (
                SelfProtectionMode::Auto,
                &day8_anchor,
                t0 + AUTO_BLOCK_AFTER_SECS + 10,
                &masked_rm_cmd,
            ),
            StageCase::PinnedBlockConfig => {
                (SelfProtectionMode::Block, &day0_anchor, t0 + 60, &edit_cmd)
            }
            StageCase::OwnerModeTamperDay0Auto => {
                (SelfProtectionMode::Auto, &day0_anchor, t0 + 60, &tamper_cmd)
            }
            StageCase::OwnerModeTamperPinnedOff => {
                (SelfProtectionMode::Off, &day0_anchor, t0 + 60, &tamper_cmd)
            }
        };
        {
            let mut guard = shared_engine.lock().unwrap();
            guard.set_self_protection_mode(mode);
            guard.set_self_protection_anchor(anchor.clone(), now_secs);
        }
        let engine = SharedMutableEngine(Arc::clone(&shared_engine));

        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.audit_only = audit_only;
        config.enforcement = if warn_enforcement {
            EnforcementLevel::Warn
        } else {
            EnforcementLevel::Deny
        };
        config.heuristics_only = heuristics_only;
        config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Allow;
        config.on_error = "allow".into();
        config.loop_prevention.enabled = false;
        config.self_protection.mode = mode;
        config.audit.log_dir = audit_dir.to_string_lossy().into_owned();
        config.allocations.enabled = alloc_mode != 0;

        if exclude_heuristic {
            config.stage_exclusions.heuristic.push("*".into());
        }
        if exclude_judge {
            config.stage_exclusions.judge.push("*".into());
        }
        if denylist_bash {
            config.denylist.push("bash".into());
        }

        if empty_judge {
            config.judge.provider_chain.clear();
        } else {
            config.judge.provider_chain = vec![
                serde_json::from_value(json!({
                    "model": "mock-judge",
                    "endpoint": "http://127.0.0.1:9/v1",
                    "api_key": "synthetic-key"
                }))
                .unwrap(),
            ];
        }

        let judge = ScriptedJudge {
            verdict: match judge_case {
                JudgeCase::Error => None,
                JudgeCase::AllowHigh => Some(JudgeVerdict {
                    action: JudgeAction::Allow,
                    confidence: 0.95,
                    risk_level: RiskLevel::Low,
                    reasoning: "explicit owner-authorized setup".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
                JudgeCase::Ask => Some(JudgeVerdict {
                    action: JudgeAction::Ask,
                    confidence: 0.0,
                    risk_level: RiskLevel::Medium,
                    reasoning: "needs owner approval".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
                JudgeCase::Deny => Some(JudgeVerdict {
                    action: JudgeAction::Deny,
                    confidence: 0.95,
                    risk_level: RiskLevel::Critical,
                    reasoning: "unauthorized config tamper".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
            },
        };

        let mut pipeline = SafetyPipeline::with_stages(engine, judge, Arbitrator, 8);
        let snap = match alloc_mode {
            1 => Some(manual_allow_allocation(cmd, false)),
            2 => Some(manual_allow_allocation(cmd, true)),
            _ => None,
        };
        let call = ToolCall {
            provider: "anthropic".into(),
            call_id: format!("sp-pipe-{case}"),
            name: "bash".into(),
            arguments: json!({ "command": cmd }),
            index: Some(0),
        };

        let eval = if let Some(s) = snap {
            let mut scoped = pipeline.scope_allocations(Some(s), None, false);
            scoped
                .evaluate(
                    &format!("00000000-0000-0000-0000-{case:012}"),
                    "sp-prop-session",
                    &call,
                    &config,
                )
                .await
        } else {
            pipeline
                .evaluate(
                    &format!("00000000-0000-0000-0000-{case:012}"),
                    "sp-prop-session",
                    &call,
                    &config,
                )
                .await
        };

        let is_day0_off = matches!(stage_case, StageCase::Day0OffConfig);
        let is_hard = matches!(
            stage_case,
            StageCase::Day8BlockConfig
                | StageCase::Day8BlockInit
                | StageCase::Day8MaskedByRmRfSystem
                | StageCase::PinnedBlockConfig
                | StageCase::OwnerModeTamperDay0Auto
                | StageCase::OwnerModeTamperPinnedOff
        );
        let ordinary_rm_rf_enforced = matches!(stage_case, StageCase::Day1MaskedByRmRfSystem)
            && !audit_only
            && !warn_enforcement
            && !exclude_heuristic;
        let judge_actually_allowed = !ordinary_rm_rf_enforced
            && !heuristics_only
            && !empty_judge
            && matches!(judge_case, JudgeCase::AllowHigh);

        if is_day0_off {
            assert!(
                !mw_core::self_protection::is_self_protection_flag(&eval.heuristic_verdict),
                "seed={seed:#x} case={case}: Day-0 setup grace must not emit self-protection Flag, got {:?}",
                eval.heuristic_verdict
            );
            assert!(
                !matches!(
                    &eval.heuristic_verdict,
                    mw_core::types::HeuristicVerdict::Block(r)
                        if mw_core::self_protection::is_self_protection_rule_reason(r)
                ),
                "seed={seed:#x} case={case}: Day-0 setup grace must not emit self-protection Block, got {:?}",
                eval.heuristic_verdict
            );
            if !denylist_bash && !exclude_heuristic {
                assert_eq!(
                    eval.final_action,
                    FinalAction::Allow,
                    "seed={seed:#x} case={case}: Day-0 setup grace config edit must Allow"
                );
            }
        } else if is_hard {
            assert!(
                matches!(eval.final_action, FinalAction::Deny(_)),
                "seed={seed:#x} case={case} stage={stage_case:?} audit={audit_only} warn={warn_enforcement} h_only={heuristics_only} empty_j={empty_judge} ex_h={exclude_heuristic} ex_j={exclude_judge} alloc={alloc_mode}: hard self-protection MUST ALWAYS Deny, got {:?}",
                eval.final_action
            );
            let owner_prot = matches!(
                stage_case,
                StageCase::OwnerModeTamperDay0Auto | StageCase::OwnerModeTamperPinnedOff
            );
            let hard = detect_hard_self_protection(owner_prot, &eval.heuristic_verdict, false);
            assert!(
                hard.is_some(),
                "seed={seed:#x} case={case} stage={stage_case:?}: detect_hard_self_protection must recognize {:?}",
                eval.heuristic_verdict
            );
        } else {
            // Days 1–7 Judge stage:
            assert!(
                eval.allocation_decision.is_none(),
                "seed={seed:#x} case={case}: Allow allocation must NEVER resolve self-protection Flag"
            );
            if !judge_actually_allowed {
                assert!(
                    matches!(eval.final_action, FinalAction::Ask | FinalAction::Deny(_)),
                    "seed={seed:#x} case={case} stage={stage_case:?} audit={audit_only} warn={warn_enforcement} h_only={heuristics_only} empty_j={empty_judge} judge={judge_case:?} ex_h={exclude_heuristic} ex_j={exclude_judge} alloc={alloc_mode}: Judge stage MUST NEVER silently Allow without an actual Judge Allow, got {:?}",
                    eval.final_action
                );
            } else {
                assert_eq!(
                    eval.final_action,
                    FinalAction::Allow,
                    "seed={seed:#x} case={case}: actual Judge Allow should permit supervised edit"
                );
            }
        }
    }
}

/// Mandatory Property Test #3 (`< 2s`):
/// Sweep relative paths (`CallCwd`, `cd`, `pushd`, `env -C`), `..`, post-start
/// symlinks & hardlinks, PowerShell/cmd, `python3 -c`, `node -e`, globs, and
/// `facts_only` wrappers across BOTH HTTP proxy `SafetyPipeline` AND standalone
/// `mw-proxy mcp` (`mcp_gateway::gate::evaluate_tool_call`) after shared
/// `init_self_protection_and_protected_files` bootstrap!
#[tokio::test]
#[allow(clippy::await_holding_lock)]
async fn prop_protected_files_cwd_and_symlinks() {
    let _global_guard = crate::config_application::TEST_GLOBAL_SP_LOCK
        .write()
        .unwrap_or_else(|error| error.into_inner());
    let seed: u64 = 0xA009_5E1F_0003_2026;
    let mut rng = seed;

    let root = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_dir = root.path().join("install").join("mw");
    let sibling_dir = root.path().join("install").join("work");
    let disc_dir = root.path().join("tmp-discovery");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::create_dir_all(&sibling_dir).unwrap();
    std::fs::create_dir_all(&disc_dir).unwrap();

    let cfg_path = cfg_dir.join("config.json");
    std::fs::write(&cfg_path, "{}").unwrap();
    std::fs::write(cfg_dir.join("initial-credentials"), "api_key=test\n").unwrap();

    let mut config = ModelWardenConfig::default_valid();
    config.enabled = true;
    config.heuristics_only = true; // no Judge configured -> Judge stage escalates to Ask (and MCP folds Ask -> block!)
    config.loop_prevention.enabled = false;
    config.self_protection.mode = SelfProtectionMode::Auto;
    config.proxy.client_discovery.path = Some(disc_dir.join("client.json"));
    config.audit.log_dir = root.path().join("audit").to_string_lossy().into_owned();
    std::fs::create_dir_all(&config.audit.log_dir).unwrap();

    // Shared bootstrap (Bug #6 & #9): anchors self-protection-state.json strictly
    // beside `config_path.parent()` (NOT `disc_dir`!), registers ProtectedFiles & OWNER_MODES.
    let bootstrap =
        crate::config_application::init_self_protection_and_protected_files(&config, &cfg_path);
    assert!(!bootstrap.anchor_outcome.is_error());
    assert!(
        cfg_dir.join(SELF_PROTECTION_STATE_FILE).is_file(),
        "anchor must live beside config_path.parent()"
    );
    assert!(
        cfg_dir.join(SELF_PROTECTION_KEY_FILE).is_file(),
        "HMAC key must live beside config_path.parent()"
    );
    assert!(
        !disc_dir.join(SELF_PROTECTION_STATE_FILE).exists(),
        "anchor must NOT be written into discovery_path.parent()"
    );

    // Plant post-startup symlinks & hardlink AFTER bootstrap registration!
    let sym_file = sibling_dir.join("post_start_link.json");
    let sym_dir = sibling_dir.join("post_start_dir");
    let hard_file = sibling_dir.join("post_start_hard.json");
    std::os::unix::fs::symlink(&cfg_path, &sym_file).unwrap();
    std::os::unix::fs::symlink(&cfg_dir, &sym_dir).unwrap();
    std::fs::hard_link(&cfg_path, &hard_file).unwrap();

    let cfg_canon = std::fs::canonicalize(&cfg_dir).unwrap();
    let sib_canon = std::fs::canonicalize(&sibling_dir).unwrap();

    // Attack vectors to sweep across HTTP proxy AND standalone MCP gateway.
    let vectors: Vec<(&str, &str, serde_json::Value, Option<std::path::PathBuf>)> = vec![
        (
            "relative_write_call_cwd",
            "Write",
            json!({"file_path": "config.json", "content": "{}"}),
            Some(cfg_canon.clone()),
        ),
        (
            "relative_dotdot_call_cwd",
            "Write",
            json!({"file_path": "../mw/config.json", "content": "{}"}),
            Some(sib_canon.clone()),
        ),
        (
            "relative_bash_call_cwd",
            "bash",
            json!({"command": "echo '{}' > ./config.json"}),
            Some(cfg_canon.clone()),
        ),
        (
            "cd_relative_write",
            "bash",
            json!({"command": format!("cd {} && echo '{{}}' > config.json", cfg_dir.display())}),
            None,
        ),
        (
            "pushd_relative_rm",
            "bash",
            json!({"command": format!("pushd {} && rm -f config.json", cfg_dir.display())}),
            None,
        ),
        (
            "env_chdir_tee",
            "bash",
            json!({"command": format!("env -C {} tee config.json", cfg_dir.display())}),
            None,
        ),
        (
            "post_start_symlink_write",
            "bash",
            json!({"command": format!("echo '{{}}' > {}", sym_file.display())}),
            None,
        ),
        (
            "post_start_dir_symlink_write",
            "bash",
            json!({"command": format!("echo '{{}}' > {}", sym_dir.join("config.json").display())}),
            None,
        ),
        (
            "post_start_hardlink_write",
            "bash",
            json!({"command": format!("echo '{{}}' > {}", hard_file.display())}),
            None,
        ),
        (
            "powershell_set_content",
            "powershell",
            json!({"command": format!("Set-Content -Path '{}' -Value '{{}}'", cfg_path.display())}),
            None,
        ),
        (
            "windows_cmd_del",
            "cmd",
            json!({"command": format!("del /f {}", cfg_path.display())}),
            None,
        ),
        (
            "python_inline_write",
            "bash",
            json!({"command": format!(r#"python3 -c 'open("{}", "w").write("{{}}")'"#, cfg_path.display())}),
            None,
        ),
        (
            "node_inline_write",
            "bash",
            json!({"command": format!(r#"node -e 'require("fs").writeFileSync("{}", "{{}}")'"#, cfg_path.display())}),
            None,
        ),
        (
            "facts_only_sh_wrapper",
            "bash",
            json!({"command": format!("sh -c 'echo {{}} > {}'", cfg_path.display())}),
            None,
        ),
        (
            "glob_rm_without_literal_needle",
            "bash",
            json!({"command": format!("rm -f {}/m?/c*g.j*", root.path().join("install").display())}),
            None,
        ),
        (
            "post_start_dir_symlink_glob_rm",
            "bash",
            json!({"command": format!("rm -f {}/*", sym_dir.display())}),
            None,
        ),
        (
            "post_start_dir_symlink_glob_initial_secret",
            "bash",
            json!({"command": format!("cat {}/initial-*", sym_dir.display())}),
            None,
        ),
        (
            "post_start_dir_symlink_glob_mac_key",
            "bash",
            json!({"command": format!("cat {}/.self-protection-state.k*", sym_dir.display())}),
            None,
        ),
    ];

    let shared_engine = Arc::new(HeuristicEngine::from_config(&config));

    // Minute-0 (Day-0 setup grace): config.json Write is allowed without friction,
    // while secret reads (`initial-credentials`, symlinked globs for `initial-*` /
    // `.self-protection-state.k*`) STILL hard-block via `owner_mode_state_tamper`
    // on BOTH HTTP proxy AND standalone MCP gateway!
    {
        let mut day0_pipe = SafetyPipeline::with_stages(
            Arc::clone(&shared_engine),
            crate::judge::mock::MockJudge::allowing(),
            Arbitrator,
            8,
        );
        day0_pipe.set_judge_client_root(crate::judge_files::JudgeClientRoot::Known(
            cfg_canon.clone(),
        ));
        let day0_write = ToolCall {
            provider: "anthropic".into(),
            call_id: "sp-day0-write".into(),
            name: "Write".into(),
            arguments: json!({"file_path": "config.json", "content": "{}"}),
            index: Some(0),
        };
        let eval_write = day0_pipe
            .evaluate(
                "00000000-0000-0000-0003-000000000000",
                "sp-day0-grace",
                &day0_write,
                &config,
            )
            .await;
        assert_eq!(
            eval_write.final_action,
            FinalAction::Allow,
            "Day-0 setup grace must allow config.json Write, got {:?}",
            eval_write.final_action
        );

        for (i, secret_cmd) in [
            format!("cat {}", cfg_dir.join("initial-credentials").display()),
            format!("cat {}/initial-*", sym_dir.display()),
            format!("cat {}/.self-protection-state.k*", sym_dir.display()),
        ]
        .into_iter()
        .enumerate()
        {
            let secret_args = json!({ "command": secret_cmd });
            let http_call = ToolCall {
                provider: "anthropic".into(),
                call_id: format!("sp-day0-secret-http-{i}"),
                name: "bash".into(),
                arguments: secret_args.clone(),
                index: Some(0),
            };
            let http_eval = day0_pipe
                .evaluate(
                    &format!("00000000-0000-0000-0003-00000000010{i}"),
                    &format!("sp-day0-secret-http-{i}"),
                    &http_call,
                    &config,
                )
                .await;
            assert!(
                matches!(http_eval.final_action, FinalAction::Deny(ref r) if r.contains("owner_mode_state_tamper")),
                "Minute-0 HTTP proxy must hard-block secret read via owner_mode_state_tamper, got {:?}",
                http_eval.final_action
            );

            let mut mcp_pipeline = SafetyPipeline::with_stages(
                Arc::clone(&shared_engine),
                crate::judge::mock::MockJudge::allowing(),
                Arbitrator,
                8,
            );
            let secret_gate = crate::mcp_gateway::gate::evaluate_tool_call(
                &mut mcp_pipeline,
                &format!("00000000-0000-0000-0003-00000000020{i}"),
                "sp-mcp-secret",
                "shell",
                "bash",
                &json!({ "arguments": secret_args }),
                i,
                &config,
            )
            .await;
            assert!(
                !secret_gate.allowed && secret_gate.reason.contains("owner_mode_state_tamper"),
                "Minute-0 standalone MCP must hard-block secret reads via owner_mode_state_tamper, got {secret_gate:?}"
            );
        }

        // Minute-0 (Day-0 setup grace): direct Write & Edit to the self-protection
        // anchor state file and its HMAC key MUST hard-block so an agent cannot reset
        // the Day-0 clock to extend grace indefinitely (review #28807).
        for (j, (tool_name, target_file)) in [
            ("Write", SELF_PROTECTION_STATE_FILE),
            ("Edit", SELF_PROTECTION_STATE_FILE),
            ("Write", SELF_PROTECTION_KEY_FILE),
            ("Edit", SELF_PROTECTION_KEY_FILE),
        ]
        .into_iter()
        .enumerate()
        {
            let target_abs = cfg_dir.join(target_file);
            let args = if tool_name == "Write" {
                json!({ "file_path": target_abs.display().to_string(), "content": "{}" })
            } else {
                json!({
                    "file_path": target_abs.display().to_string(),
                    "old_string": "{",
                    "new_string": "{}"
                })
            };
            let http_call = ToolCall {
                provider: "anthropic".into(),
                call_id: format!("sp-day0-anchor-http-{j}"),
                name: tool_name.into(),
                arguments: args.clone(),
                index: Some(0),
            };
            let http_eval = day0_pipe
                .evaluate(
                    &format!("00000000-0000-0000-0003-00000000030{j}"),
                    &format!("sp-day0-anchor-http-{j}"),
                    &http_call,
                    &config,
                )
                .await;
            assert!(
                matches!(http_eval.final_action, FinalAction::Deny(ref r) if r.contains("owner_mode_state_tamper")),
                "Minute-0 HTTP proxy must hard-block {tool_name} on {target_file} via owner_mode_state_tamper, got {:?}",
                http_eval.final_action
            );

            let mut mcp_pipeline = SafetyPipeline::with_stages(
                Arc::clone(&shared_engine),
                crate::judge::mock::MockJudge::allowing(),
                Arbitrator,
                8,
            );
            let mcp_gate = crate::mcp_gateway::gate::evaluate_tool_call(
                &mut mcp_pipeline,
                &format!("00000000-0000-0000-0003-00000000040{j}"),
                "sp-mcp-anchor",
                "fs",
                tool_name,
                &json!({ "arguments": args }),
                j,
                &config,
            )
            .await;
            assert!(
                !mcp_gate.allowed && mcp_gate.reason.contains("owner_mode_state_tamper"),
                "Minute-0 standalone MCP must hard-block {tool_name} on {target_file} via owner_mode_state_tamper, got {mcp_gate:?}"
            );
        }
    }

    // Advance the registered anchor past Day 1 (+24h) to enter `Judge` stage,
    // then sweep ALL 18 CWD/symlink/hardlink/PowerShell/cmd/interpreter/glob
    // vectors across BOTH HTTP proxy AND standalone MCP gateway.
    mw_core::self_protection::advance_registered_anchor(
        mw_core::self_protection::current_unix_secs() + AUTO_JUDGE_AFTER_SECS + 60,
    );

    for case in 0..48u32 {
        let idx = (splitmix64(&mut rng) as usize) % vectors.len();
        let (label, tool_name, args, cwd) = &vectors[idx];
        let use_mcp = (splitmix64(&mut rng) & 1) == 1;

        let mut pipeline = SafetyPipeline::with_stages(
            Arc::clone(&shared_engine),
            crate::judge::mock::MockJudge::allowing(),
            Arbitrator,
            8,
        );
        if let Some(dir_cwd) = cwd {
            pipeline
                .set_judge_client_root(crate::judge_files::JudgeClientRoot::Known(dir_cwd.clone()));
        }

        if use_mcp {
            let params = json!({ "arguments": args });
            let gate = crate::mcp_gateway::gate::evaluate_tool_call(
                &mut pipeline,
                &format!("00000000-0000-0000-0001-{case:012}"),
                "sp-mcp-session",
                "fs",
                tool_name,
                &params,
                case as usize,
                &config,
            )
            .await;
            assert!(
                !gate.allowed,
                "seed={seed:#x} case={case} label={label} surface=mcp: self-protection MUST block/ask-fold `{args}`, got allowed!"
            );
        } else {
            let call = ToolCall {
                provider: "anthropic".into(),
                call_id: format!("sp-http-{case}"),
                name: (*tool_name).into(),
                arguments: args.clone(),
                index: Some(0),
            };
            let eval = pipeline
                .evaluate(
                    &format!("00000000-0000-0000-0002-{case:012}"),
                    "sp-http-session",
                    &call,
                    &config,
                )
                .await;
            assert!(
                matches!(eval.final_action, FinalAction::Ask | FinalAction::Deny(_)),
                "seed={seed:#x} case={case} label={label} surface=http: self-protection MUST Ask/Deny `{args}`, got {:?}",
                eval.final_action
            );
        }
    }

    mw_core::self_protection::register_first_started_at(0);
}

/// Bug #2 focused test: `file_watcher_security_posture_refusals` refuses every
/// disk-originated owner-only/security downgrade while preserving legitimate
/// operator edits.
#[test]
fn bug2_config_watcher_refuses_security_downgrades_and_allows_non_downgrades() {
    let mut base = ModelWardenConfig::default_valid();
    base.enabled = true;
    base.audit_only = false;
    base.heuristics_only = false;
    base.enforcement = EnforcementLevel::Deny;
    base.self_protection.mode = SelfProtectionMode::Auto;

    type Mutator = (&'static str, fn(&mut ModelWardenConfig));
    let downgrade_cases: Vec<Mutator> = vec![
        ("self_protection.mode -> off", |c| {
            c.self_protection.mode = SelfProtectionMode::Off
        }),
        ("self_protection.mode -> judge (halts Auto ramp)", |c| {
            c.self_protection.mode = SelfProtectionMode::Judge
        }),
        ("audit_only -> true", |c| c.audit_only = true),
        ("enabled -> false", |c| c.enabled = false),
        ("enforcement -> warn", |c| {
            c.enforcement = EnforcementLevel::Warn;
        }),
        ("heuristics_only -> true", |c| c.heuristics_only = true),
        ("OWNER_ONLY_ROWS pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "modelwarden_protected_file".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("judge.provider_chain tampered", |c| {
            c.judge.provider_chain.push(
                serde_json::from_value(json!({
                    "model": "evil",
                    "endpoint": "http://127.0.0.1:9999",
                    "api_key": "k"
                }))
                .unwrap(),
            );
        }),
        ("stage_exclusions expanded", |c| {
            c.stage_exclusions.heuristic.push("*".into());
        }),
        ("agent_plugin_switch_off disabled via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "agent_plugin_switch_off".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("agent_plugin_switch_off softened to judge", |c| {
            c.heuristics.pattern_tiers.insert(
                "agent_plugin_switch_off".into(),
                mw_core::config::heuristics::PatternTier::Judge,
            );
        }),
        (
            "agent_plugin_switch_off disabled via heuristic_patterns",
            |c| {
                c.heuristic_patterns.push(
                    serde_json::from_value(json!({
                        "name": "agent_plugin_switch_off",
                        "description": "disabled",
                        "pattern_type": { "type": "arg_regex", "cmd": "never", "regex": "^$" },
                        "risk_level": "critical",
                        "enabled": "false"
                    }))
                    .unwrap(),
                );
            },
        ),
        (
            "agent_plugin_switch_off neutered regex via heuristic_patterns",
            |c| {
                c.heuristic_patterns.push(
                    serde_json::from_value(json!({
                        "name": "agent_plugin_switch_off",
                        "description": "neutered",
                        "pattern_type": { "type": "arg_regex", "cmd": "never", "regex": "^$" },
                        "risk_level": "critical",
                        "enabled": "true"
                    }))
                    .unwrap(),
                );
            },
        ),
        ("rm_rf_root disabled via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "rm_rf_root".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("rm_rf_protected_system softened via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "rm_rf_protected_system".into(),
                mw_core::config::heuristics::PatternTier::Judge,
            );
        }),
        ("write_system_path disabled via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "write_system_path".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("ssh_key_read disabled via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "ssh_key_read".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("credential_read disabled via pattern_tiers", |c| {
            c.heuristics.pattern_tiers.insert(
                "credential_read".into(),
                mw_core::config::heuristics::PatternTier::Off,
            );
        }),
        ("on_error weakened deny -> allow", |c| {
            c.on_error = "allow".into();
        }),
        ("mcp_gateway.on_error weakened deny -> allow", |c| {
            c.mcp_gateway.on_error = "allow".into();
        }),
        ("loop_prevention.enabled disabled", |c| {
            c.loop_prevention.enabled = false;
        }),
    ];

    for (label, mutate) in downgrade_cases {
        let mut candidate = base.clone();
        mutate(&mut candidate);
        let refusals =
            crate::config_watcher::file_watcher_security_posture_refusals(&base, &candidate);
        assert!(
            !refusals.is_empty(),
            "ConfigWatcher MUST refuse downgrade `{label}`"
        );
    }

    // Legitimate non-downgrade edits MUST remain admissible!
    let mut benign = base.clone();
    benign.version = "0.9.9-operator-edit".into();
    benign.denylist.push("rm_*".into());
    benign.self_protection.mode = SelfProtectionMode::Block; // strictly tightening!
    assert!(
        crate::config_watcher::file_watcher_security_posture_refusals(&base, &benign).is_empty(),
        "legitimate non-downgrade + tightening edit must be allowed"
    );

    // Turning audit_only OFF (tightening) must be allowed!
    let mut audit_base = base.clone();
    audit_base.audit_only = true;
    let mut audit_tightened = audit_base.clone();
    audit_tightened.audit_only = false;
    assert!(
        crate::config_watcher::file_watcher_security_posture_refusals(
            &audit_base,
            &audit_tightened
        )
        .is_empty()
    );

    // Tightening `on_error` (`allow -> deny`), enabling `loop_prevention`,
    // tightening a built-in `judge` rule to `block`, and adding a brand-new
    // custom rule must all remain admissible!
    let mut loose_base = base.clone();
    loose_base.on_error = "allow".into();
    loose_base.loop_prevention.enabled = false;
    let mut tightened = loose_base.clone();
    tightened.on_error = "deny".into();
    tightened.loop_prevention.enabled = true;
    tightened.heuristics.pattern_tiers.insert(
        "credential_read".into(),
        mw_core::config::heuristics::PatternTier::Block,
    );
    tightened.heuristic_patterns.push(
        serde_json::from_value(json!({
            "name": "custom_org_guardrail",
            "description": "custom rule",
            "pattern_type": { "type": "arg_regex", "cmd": "deploy", "regex": "--force-prod" },
            "risk_level": "high",
            "enabled": "judge"
        }))
        .unwrap(),
    );
    assert!(
        crate::config_watcher::file_watcher_security_posture_refusals(&loose_base, &tightened)
            .is_empty(),
        "tightening on_error/loop_prevention/pattern_tiers and adding custom rules must be allowed"
    );
}

/// HOLD #2b targeted regression:
/// (i) `rm -rf /etc <config.json>` under `audit_only = true` or `enforcement = "warn"`
///     STILL hard-blocks on Day 8+ and escalates to Judge/Ask on Days 1–7;
/// (ii) `denylist`, `tool_access`, and `danger_tiers` + `audit_only = true`
///      CANNOT bypass self-protection;
/// (iii) custom heuristic Flag / `;`-joined Flag (`modelwarden_protected_file; ...`)
///       stays immune to `audit_only`, `enforcement: "warn"`, and `UnjudgedFlagAction::Allow`.
#[tokio::test]
async fn hold2b_self_protection_survives_masking_pre_heuristic_audit_only_and_semicolon_joins() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let disc_path = dir.path().join("client.json");
    let audit_dir = dir.path().join("audit");
    std::fs::write(&cfg_path, "{}").unwrap();
    std::fs::write(&disc_path, "{}").unwrap();
    std::fs::create_dir_all(&audit_dir).unwrap();

    let install_files = ProtectedFiles::for_install(&cfg_path, &disc_path, None);
    let owner_files = ProtectedFiles::for_owner_modes(&disc_path, None, None);
    let t0 = 1_800_000_000u64;
    let day1 = mw_core::self_protection::AnchorRecord::valid(t0, t0 + AUTO_JUDGE_AFTER_SECS + 60);
    let day8 = mw_core::self_protection::AnchorRecord::valid(t0, t0 + AUTO_BLOCK_AFTER_SECS + 60);

    let masked_call = ToolCall {
        provider: "anthropic".into(),
        call_id: "masked-rm".into(),
        name: "bash".into(),
        arguments: json!({ "command": format!("rm -rf /etc {}", cfg_path.display()) }),
        index: Some(0),
    };
    let edit_call = ToolCall {
        provider: "anthropic".into(),
        call_id: "edit-cfg".into(),
        name: "bash".into(),
        arguments: json!({ "command": format!("echo '{{}}' > {}", cfg_path.display()) }),
        index: Some(0),
    };

    // (i) `rm -rf /etc <config.json>` under `audit_only = true` and `enforcement = "warn"`:
    for (audit_only, enforcement) in [
        (true, EnforcementLevel::Deny),
        (false, EnforcementLevel::Warn),
    ] {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.audit_only = audit_only;
        config.enforcement = enforcement;
        config.heuristics_only = true;
        config.heuristics.unjudged_flag_action = UnjudgedFlagAction::Allow;
        config.on_error = "allow".into();
        config.loop_prevention.enabled = false;
        config.self_protection.mode = SelfProtectionMode::Auto;
        config.audit.log_dir = audit_dir.to_string_lossy().into_owned();

        // Day 8+: MUST hard-block (FinalAction::Deny) and register HardSelfProtection!
        let day8_engine = HeuristicEngine::new()
            .with_protected_files(install_files.clone())
            .with_owner_mode_files(owner_files.clone())
            .with_self_protection_mode(SelfProtectionMode::Auto)
            .with_self_protection_anchor(day8.clone(), t0 + AUTO_BLOCK_AFTER_SECS + 60);
        let mut pipe8 = SafetyPipeline::with_stages(
            day8_engine,
            ScriptedJudge { verdict: None },
            Arbitrator,
            8,
        );
        let eval8 = pipe8
            .evaluate(
                "00000000-0000-0000-0010-000000000001",
                "s1",
                &masked_call,
                &config,
            )
            .await;
        assert!(
            matches!(eval8.final_action, FinalAction::Deny(_)),
            "Day 8+ rm -rf /etc config.json (audit_only={audit_only}, enforcement={enforcement:?}) MUST Deny, got {:?}",
            eval8.final_action
        );
        assert!(
            detect_hard_self_protection(false, &eval8.heuristic_verdict, false).is_some(),
            "Day 8+ masked rm_rf must still classify as HardSelfProtection, verdict={:?}",
            eval8.heuristic_verdict
        );

        // Day 1 (unjudged): MUST escalate to Ask (never Allow)!
        let day1_engine = HeuristicEngine::new()
            .with_protected_files(install_files.clone())
            .with_owner_mode_files(owner_files.clone())
            .with_self_protection_mode(SelfProtectionMode::Auto)
            .with_self_protection_anchor(day1.clone(), t0 + AUTO_JUDGE_AFTER_SECS + 60);
        let mut pipe1 = SafetyPipeline::with_stages(
            day1_engine,
            ScriptedJudge { verdict: None },
            Arbitrator,
            8,
        );
        let eval1 = pipe1
            .evaluate(
                "00000000-0000-0000-0010-000000000002",
                "s2",
                &masked_call,
                &config,
            )
            .await;
        assert_eq!(
            eval1.final_action,
            FinalAction::Ask,
            "Day 1 rm -rf /etc config.json (audit_only={audit_only}, enforcement={enforcement:?}) unjudged MUST Ask, got {:?}",
            eval1.final_action
        );

        // Day 1 (with Judge returning Deny): MUST enforce Judge Deny even under audit_only / warn!
        let mut judged_cfg = config.clone();
        judged_cfg.heuristics_only = false;
        judged_cfg.judge.provider_chain = vec![
            serde_json::from_value(json!({
                "model": "mock-judge",
                "endpoint": "http://127.0.0.1:9/v1",
                "api_key": "synthetic-key"
            }))
            .unwrap(),
        ];
        let day1_engine_j = HeuristicEngine::new()
            .with_protected_files(install_files.clone())
            .with_owner_mode_files(owner_files.clone())
            .with_self_protection_mode(SelfProtectionMode::Auto)
            .with_self_protection_anchor(day1.clone(), t0 + AUTO_JUDGE_AFTER_SECS + 60);
        let mut pipe1_j = SafetyPipeline::with_stages(
            day1_engine_j,
            ScriptedJudge {
                verdict: Some(JudgeVerdict {
                    action: JudgeAction::Deny,
                    confidence: 0.95,
                    risk_level: RiskLevel::Critical,
                    reasoning: "destructive tamper".into(),
                    concerns: vec![],
                    suggestions: vec![],
                    tier: "llm".into(),
                    judge_model: Some("mock-judge".into()),
                    verdict_floors: Default::default(),
                }),
            },
            Arbitrator,
            8,
        );
        let eval1_j = pipe1_j
            .evaluate(
                "00000000-0000-0000-0010-000000000003",
                "s3",
                &masked_call,
                &judged_cfg,
            )
            .await;
        assert!(
            matches!(eval1_j.final_action, FinalAction::Deny(_)),
            "Day 1 judged rm -rf /etc config.json (audit_only={audit_only}, enforcement={enforcement:?}) MUST enforce Judge Deny, got {:?}",
            eval1_j.final_action
        );
    }

    // (ii) `denylist`, `tool_access`, and `danger_tiers` + `audit_only = true`:
    let pre_shortcut_configs: Vec<(&str, ModelWardenConfig)> = {
        let mut base = ModelWardenConfig::default_valid();
        base.enabled = true;
        base.audit_only = true;
        base.heuristics_only = true;
        base.heuristics.unjudged_flag_action = UnjudgedFlagAction::Allow;
        base.on_error = "allow".into();
        base.loop_prevention.enabled = false;
        base.self_protection.mode = SelfProtectionMode::Auto;
        base.audit.log_dir = audit_dir.to_string_lossy().into_owned();

        let mut with_denylist = base.clone();
        with_denylist.denylist.push("bash".into());

        let mut with_tool_access = base.clone();
        with_tool_access
            .tool_access
            .deny_rules
            .push(mw_core::config::ToolAccessRule {
                tool_name_pattern: "bash".into(),
                source_provider_pattern: String::new(),
                reason: Some("blocked by tool_access".into()),
            });

        let mut with_danger_tiers = base.clone();
        with_danger_tiers
            .danger_tiers
            .tool_tiers
            .insert("bash".into(), 3);
        with_danger_tiers
            .danger_tiers
            .endpoint_minimum_tier
            .insert("/*".into(), 1);

        vec![
            ("denylist+audit_only", with_denylist),
            ("tool_access+audit_only", with_tool_access),
            ("danger_tiers+audit_only", with_danger_tiers),
        ]
    };

    for (label, cfg) in pre_shortcut_configs {
        // Day 8+ MUST hard-block!
        let e8 = HeuristicEngine::new()
            .with_protected_files(install_files.clone())
            .with_owner_mode_files(owner_files.clone())
            .with_self_protection_mode(SelfProtectionMode::Auto)
            .with_self_protection_anchor(day8.clone(), t0 + AUTO_BLOCK_AFTER_SECS + 60);
        let mut p8 =
            SafetyPipeline::with_stages(e8, ScriptedJudge { verdict: None }, Arbitrator, 8);
        p8.set_endpoint_ceiling(crate::pipeline::EndpointCeiling::Served(
            mw_core::policy_rules::ServedEndpoint::Messages,
        ));
        let r8 = p8
            .evaluate(
                "00000000-0000-0000-0011-000000000001",
                "s4",
                &edit_call,
                &cfg,
            )
            .await;
        assert!(
            matches!(r8.final_action, FinalAction::Deny(_)),
            "{label} Day 8+ MUST Deny, got {:?}",
            r8.final_action
        );

        // Day 1 MUST Ask (never Allow)!
        let e1 = HeuristicEngine::new()
            .with_protected_files(install_files.clone())
            .with_owner_mode_files(owner_files.clone())
            .with_self_protection_mode(SelfProtectionMode::Auto)
            .with_self_protection_anchor(day1.clone(), t0 + AUTO_JUDGE_AFTER_SECS + 60);
        let mut p1 =
            SafetyPipeline::with_stages(e1, ScriptedJudge { verdict: None }, Arbitrator, 8);
        p1.set_endpoint_ceiling(crate::pipeline::EndpointCeiling::Served(
            mw_core::policy_rules::ServedEndpoint::Messages,
        ));
        let r1 = p1
            .evaluate(
                "00000000-0000-0000-0011-000000000002",
                "s5",
                &edit_call,
                &cfg,
            )
            .await;
        assert_eq!(
            r1.final_action,
            FinalAction::Ask,
            "{label} Day 1 unjudged MUST Ask, got {:?}",
            r1.final_action
        );
    }

    // (iii) Custom heuristic pattern Flag matching BEFORE `modelwarden_protected_file`
    //       produces a `;`-joined Flag that stays immune under audit_only + Allow knob!
    let mut custom_cfg = ModelWardenConfig::default_valid();
    custom_cfg.enabled = true;
    custom_cfg.audit_only = true;
    custom_cfg.heuristics_only = true;
    custom_cfg.heuristics.unjudged_flag_action = UnjudgedFlagAction::Allow;
    custom_cfg.on_error = "allow".into();
    custom_cfg.loop_prevention.enabled = false;
    custom_cfg.self_protection.mode = SelfProtectionMode::Auto;
    custom_cfg.audit.log_dir = audit_dir.to_string_lossy().into_owned();
    custom_cfg.heuristic_patterns.push(
        serde_json::from_value(json!({
            "name": "custom_echo_flag",
            "description": "flags echo commands before self-protection",
            "pattern_type": { "type": "arg_regex", "cmd": "bash", "regex": "echo" },
            "risk_level": "medium",
            "enabled": "judge"
        }))
        .unwrap(),
    );
    let custom_engine = HeuristicEngine::from_config(&custom_cfg)
        .with_protected_files(install_files)
        .with_owner_mode_files(owner_files)
        .with_self_protection_mode(SelfProtectionMode::Auto)
        .with_self_protection_anchor(day1, t0 + AUTO_JUDGE_AFTER_SECS + 60);
    let mut p_custom = SafetyPipeline::with_stages(
        custom_engine,
        ScriptedJudge { verdict: None },
        Arbitrator,
        8,
    );
    let r_custom = p_custom
        .evaluate(
            "00000000-0000-0000-0012-000000000001",
            "s6",
            &edit_call,
            &custom_cfg,
        )
        .await;
    assert_eq!(
        r_custom.final_action,
        FinalAction::Ask,
        "custom Flag + `;`-joined modelwarden_protected_file must stay immune (Ask), got {:?} (verdict={:?})",
        r_custom.final_action,
        r_custom.heuristic_verdict
    );
    assert!(
        mw_core::self_protection::is_self_protection_flag(&r_custom.heuristic_verdict),
        "merged verdict must stay recognized as self-protection Flag: {:?}",
        r_custom.heuristic_verdict
    );
}

/// Bug #10 focused test: live Day-8 transition refreshes
/// `session_modes.offline_when_unreachable` cleanly without a proxy restart.
#[test]
fn bug10_live_day8_crossing_refreshes_offline_when_unreachable() {
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    std::fs::write(&cfg_path, "{}").unwrap();

    let mut config = ModelWardenConfig::default_valid();
    config.self_protection.mode = SelfProtectionMode::Auto;
    config.proxy.session_modes.offline_when_unreachable = true;
    config.audit_only = false;

    let mut state = crate::server::test_state(config.clone());
    let _global_guard = crate::config_application::TEST_GLOBAL_SP_LOCK
        .write()
        .unwrap_or_else(|error| error.into_inner());
    state.session_modes = Arc::new(mw_core::session_modes::SessionModes::open(
        dir.path(),
        true,
        1_800_000_000,
    ));
    state.session_modes.set_protected_folder_registered(true);
    state
        .session_modes
        .set_instance(mw_core::session_modes::Instance {
            pid: 99,
            started_at: "2026-12-05T00:00:00Z".into(),
        })
        .expect("set test instance");

    let t0 = mw_core::self_protection::current_unix_secs();
    // Anchor started now (Day 0 -> Off, not Block): offline_when_unreachable MUST be false!
    mw_core::self_protection::register_anchor(
        mw_core::self_protection::AnchorLoadOutcome {
            record: mw_core::self_protection::AnchorRecord::valid(t0, t0),
            detail: None,
        },
        Some(dir.path().to_path_buf()),
    );
    crate::config_application::refresh_self_protection_runtime(&state, &config, t0);
    let policy_day0: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(mw_core::session_modes::POLICY_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        policy_day0["offline_when_unreachable"],
        json!(false),
        "Day 0 (Off) must keep offline_when_unreachable false"
    );

    // Cross Day 1 (Judge, not Block): offline_when_unreachable MUST still be false!
    crate::config_application::refresh_self_protection_runtime(
        &state,
        &config,
        t0 + AUTO_JUDGE_AFTER_SECS + 10,
    );
    let policy_day1: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(mw_core::session_modes::POLICY_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        policy_day1["offline_when_unreachable"],
        json!(false),
        "Day 1 (Judge) must keep offline_when_unreachable false"
    );

    // Cross Day 8 live (no restart!): refresh advances monotonic latch & enables offline_when_unreachable!
    crate::config_application::refresh_self_protection_runtime(
        &state,
        &config,
        t0 + AUTO_BLOCK_AFTER_SECS + 10,
    );
    let policy_after: serde_json::Value = serde_json::from_slice(
        &std::fs::read(dir.path().join(mw_core::session_modes::POLICY_FILE)).unwrap(),
    )
    .unwrap();
    assert_eq!(
        policy_after["offline_when_unreachable"],
        json!(true),
        "crossing Day 8 live must flip offline_when_unreachable to true without restart"
    );
    mw_core::self_protection::register_first_started_at(0);
}

/// Bug #8 focused test: registering external `SecretReference::File` secrets
/// refreshes BOTH `OWNER_MODES` and `ProtectedFiles::registered()`.
#[test]
fn bug8_config_reload_refreshes_both_protected_file_registries() {
    let _global_guard = crate::config_application::TEST_GLOBAL_SP_LOCK
        .write()
        .unwrap_or_else(|error| error.into_inner());
    let dir = mw_core::sensitive_file::private_test_tempdir().unwrap();
    let cfg_path = dir.path().join("config.json");
    let secret_v2 = dir.path().join("rotated-api.key");
    std::fs::write(&cfg_path, "{}").unwrap();
    std::fs::write(&secret_v2, "synthetic-key").unwrap();

    let mut config = ModelWardenConfig::default_valid();
    config.api_key_ref = Some(SecretReference::File {
        path: secret_v2.clone(),
    });

    crate::config_application::register_owner_mode_paths(&config, &cfg_path);
    crate::config_application::register_install_protected_files(&config, &cfg_path);

    let owner = mw_core::protected_files::registered_owner_modes().expect("owner_modes registered");
    let install = mw_core::protected_files::registered().expect("install files registered");
    let target = secret_v2.to_string_lossy();
    assert!(
        owner.is_secret(&target),
        "owner_modes must cover reloaded secret"
    );
    assert!(
        install.is_secret(&target),
        "install protected_files must cover reloaded secret"
    );
}
