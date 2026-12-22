//! Learning consumes only actual runtime judge results. Store failures cannot
//! replace the decision already reached for the request.

use super::*;
use mw_core::allocations::{AllocationError, AllocationKind, AllocationLearningInput};
use mw_core::types::{JudgeAction, RiskLevel};

pub(super) fn smart_mode_enabled(config: &ModelWardenConfig) -> bool {
    config.enabled && config.judge.smart_mode
}

impl<H: HeuristicEvaluator, J: JudgeEvaluator, A: ArbitrationEngine> SafetyPipeline<H, J, A> {
    pub(super) async fn learn_allocation_from_evaluation(
        &mut self,
        evaluation: &Evaluation,
        session_id: &str,
        config: &ModelWardenConfig,
        smart_mode: bool,
        origin: EvaluationOrigin,
        trusted: bool,
    ) {
        if !smart_mode
            || !config.allocations.enabled
            || !config.allocations.learn_from_judge
            || origin != EvaluationOrigin::Runtime
            || trusted
            || evaluation.allocation_decision.is_some()
            || matches!(evaluation.heuristic_verdict, HeuristicVerdict::Block(_))
            // A chain verdict, built-in precheck, or MCP tools/list poisoning
            // flag depends on context outside this command string alone; an
            // allocation keys on the command alone and must not learn it.
            || evaluation.chain_match.is_some()
            || self.builtin_precheck(&evaluation.tool_call).is_some()
            || self.mcp_precheck_flag.is_some()
        {
            return;
        }
        let Some(verdict) = evaluation.judge_verdict.as_ref() else {
            return;
        };
        // BUG-019-04: never learn a permanent `Allow` (or any verdict from an
        // overridden evaluation) when `final_action` is not `Allow` or when
        // post-arbitration caps/floors (`VerdictFloors`, `cut_script_cap`,
        // `rescue_gap_cap`, `repeat_floor`, `kill_switch`, `extension_tightened_by`)
        // or skip reasons altered the disposition.
        let post_judge_overridden = !verdict.verdict_floors.is_empty()
            || evaluation.judge_skip_reason.is_some()
            || evaluation.extension_tightened_by.is_some()
            || evaluation
                .repeat_floor
                .as_ref()
                .is_some_and(|floor| floor.applied)
            || evaluation
                .judge_verdict_source
                .as_deref()
                .is_some_and(|source| {
                    source.contains("cap")
                        || source.contains("kill_switch")
                        || source.contains("floor")
                        || source.contains(crate::judge_context::CHANGED_FILE_REJUDGED)
                });
        if post_judge_overridden {
            return;
        }
        if matches!(verdict.action, JudgeAction::Allow)
            && !matches!(evaluation.final_action, FinalAction::Allow)
        {
            return;
        }
        if !verdict.confidence.is_finite() || !(0.0..=1.0).contains(&verdict.confidence) {
            return;
        }
        let tool = &evaluation.tool_call;
        let wrapper_name = mw_core::wrapper_tools::wrapper_match_name(&tool.provider, &tool.name);
        let Some(command) = extract_wrapped_command(wrapper_name, &tool.arguments) else {
            return;
        };
        // Unsupported shell syntax (`for`/`while`/`if`/`case`/`<(...)`) and
        // out-of-bounds runtime inputs are not storage failures. Note that
        // `canonicalize_command` returns `Ok("allocation-v1:opaque;...")` for
        // unsupported syntax, whereas `hard_safety_floor` rejects it with
        // `InvalidPattern`; check `hard_safety_floor` up front so those commands
        // return cleanly without emitting `allocations.learn_failed`, while
        // `Ok(true)` (built-in safety floor) still proceeds to `learn_from_judge`
        // so any existing candidate gets `FloorBlocked`-pruned.
        match mw_core::allocations::hard_safety_floor(&command, AllocationKind::Exact) {
            Ok(_) => {}
            Err(AllocationError::InvalidPattern | AllocationError::BoundExceeded) => return,
            Err(_) => return,
        }
        let Some(snapshot) = self.allocation_snapshot.as_ref() else {
            return;
        };
        let route = self.route_canonical.as_deref().unwrap_or(&self.route_model);
        let route_scope = (!route.is_empty()).then_some(route);
        let workspace_root = self.allocation_workspace_root(config);
        let context_scope = self.allocation_context_scope(config);
        let header_session_id = self.allocation_session_explicit.then_some(session_id);
        if tool.name.is_empty()
            || tool.name.len() > 256
            || tool.name.chars().any(char::is_control)
            || route_scope.is_some_and(|scope| {
                scope.len() > 256 || scope.trim() != scope || scope.chars().any(char::is_control)
            })
            || header_session_id.is_some_and(|session| {
                session.is_empty() || session.len() > 4096 || session.chars().any(char::is_control)
            })
        {
            return;
        }
        let now = chrono::Utc::now();
        // The immutable request view supplies authority for this exact grant;
        // the store rejects a retired incarnation. Headerless clients only
        // update existing occurrence history and never acquire rejudge authority.
        let rejudge = if self.allocation_session_explicit
            && matches!(evaluation.heuristic_verdict, HeuristicVerdict::Flag(_))
        {
            snapshot
                .lookup_rejudge_target(AllocationQuery {
                    command: &command,
                    tool_name: &tool.name,
                    route_scope,
                    context_scope: context_scope.as_deref(),
                    workspace_root: &workspace_root,
                    now,
                    allow_live_judge: true,
                })
                .ok()
                .flatten()
        } else {
            None
        };
        let Some(permit) = self.allocation_permit.as_mut() else {
            return;
        };
        let _ = permit
            .learn_from_judge(
                snapshot,
                AllocationLearningInput {
                    command: &command,
                    tool_name: &tool.name,
                    route_scope,
                    context_scope: context_scope.as_deref(),
                    verdict: match verdict.action {
                        JudgeAction::Allow => AllocationVerdict::Allow,
                        JudgeAction::Ask => AllocationVerdict::Ask,
                        JudgeAction::Deny => AllocationVerdict::Deny,
                    },
                    confidence: (verdict.confidence * 100.0).floor() as u8,
                    risk_tier: match verdict.risk_level {
                        RiskLevel::Low => 0,
                        RiskLevel::Medium => 1,
                        RiskLevel::High => 2,
                        RiskLevel::Critical => 3,
                    },
                    header_session_id,
                    rejudge,
                },
                now,
            )
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::allocations_runtime::AllocationsRuntime;
    use crate::judge::{JudgeEngineOutcome, JudgeEvaluator, JudgeRequest};
    use mw_core::{
        allocations::AllocationLearningOutcome,
        arbitration::Arbitrator,
        observability::ErrorStore,
        types::{JudgeVerdict, ToolCall},
    };
    use serde_json::json;
    use std::sync::{Arc, Mutex};

    struct FixedHeuristic(HeuristicVerdict);
    impl HeuristicEvaluator for FixedHeuristic {
        fn evaluate(&self, _: &ToolCall) -> HeuristicVerdict {
            self.0.clone()
        }
    }

    struct FixedJudge(JudgeVerdict);
    #[async_trait::async_trait]
    impl JudgeEvaluator for FixedJudge {
        async fn evaluate(&self, _: &JudgeRequest<'_>) -> JudgeEngineOutcome {
            JudgeEngineOutcome {
                verdict: Some(self.0.clone()),
                salvage_source: None,
            }
        }
    }

    fn smart_config() -> ModelWardenConfig {
        let mut config = ModelWardenConfig::default_valid();
        config.enabled = true;
        config.heuristics_only = false;
        config.audit.enabled = false;
        config.judge.smart_mode = true;
        config.judge.review_policy = mw_core::config::JudgeReviewPolicy::FlaggedOnly;
        config.judge.provider_chain = vec![mw_core::config::JudgeProvider {
            enabled: true,
            provider_ref: None,
            reasoning_effort: None,
            model: "fixture-judge".into(),
            endpoint: "http://judge.invalid/v1/chat/completions".into(),
            api_key_ref: None,
            license_provider: None,
            api_key: "fixture-key".into(),
            parameters: None,
            custom_instructions: None,
            instruction_mode: Default::default(),
        }];
        config.allocations.enabled = true;
        config.allocations.learn_from_judge = true;
        config.allocations.min_confidence = 80;
        config
    }

    fn bash_tool(command: &str) -> ToolCall {
        ToolCall {
            provider: "anthropic".into(),
            call_id: "call-alloc-learn".into(),
            name: "bash".into(),
            arguments: json!({"command": command}),
            index: Some(0),
        }
    }

    fn allow_verdict() -> JudgeVerdict {
        JudgeVerdict {
            action: JudgeAction::Allow,
            confidence: 0.99,
            risk_level: RiskLevel::Low,
            reasoning: "safe fixture".into(),
            concerns: Vec::new(),
            suggestions: Vec::new(),
            tier: "llm".into(),
            judge_model: Some("fixture-judge".into()),
            verdict_floors: Default::default(),
        }
    }

    async fn run_command_through_learning(
        runtime: &AllocationsRuntime,
        errors: &Arc<Mutex<ErrorStore>>,
        config: &ModelWardenConfig,
        command: &str,
        tool_name: &str,
        session_id: &str,
        route_model: &str,
    ) {
        let mut pipeline = SafetyPipeline::with_stages(
            FixedHeuristic(HeuristicVerdict::Flag("fixture-flag".into())),
            FixedJudge(allow_verdict()),
            Arbitrator,
            8,
        );
        pipeline.evaluation_origin = EvaluationOrigin::Runtime;
        pipeline.error_store = Some(errors.clone());
        pipeline.route_model = route_model.to_string();
        let snapshot = runtime
            .capture_lookup_snapshot(&config.allocations)
            .await
            .unwrap();
        let permit = runtime.begin_evaluation().await.unwrap();
        let mut call = bash_tool(command);
        call.name = tool_name.to_string();
        let mut scoped = pipeline.scope_allocations(snapshot, Some(permit), true);
        let evaluation = scoped
            .evaluate_with_context("trace-alloc-learn", session_id, &call, config, None)
            .await;
        assert!(
            evaluation.judge_verdict.is_some(),
            "test fixture must invoke judge so learn_allocation_from_evaluation executes for {command:?}"
        );
    }

    #[tokio::test]
    async fn unsupported_shell_syntax_and_out_of_bounds_inputs_emit_zero_learn_errors() {
        let config = smart_config();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let runtime = AllocationsRuntime::new(None, errors.clone());
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        runtime.commit_config(prepared).unwrap();

        let unsupported_commands = [
            "for f in *.rs; do echo \"$f\"; done",
            "while read -r line; do echo \"$line\"; done < file.txt",
            "if [ -f Cargo.toml ]; then echo ok; fi",
            "case \"$1\" in a) echo a ;; esac",
            "echo \"$((1 + 2))\"",
        ];
        for (i, cmd) in unsupported_commands.iter().enumerate() {
            // Confirm why the old check missed these: canonicalize_command returned
            // Ok("allocation-v1:opaque;...") while hard_safety_floor returns Err(InvalidPattern).
            assert!(
                mw_core::allocations::canonicalize_command(cmd).is_ok(),
                "fixture {cmd:?} must exercise opaque canonicalization"
            );
            assert_eq!(
                mw_core::allocations::hard_safety_floor(cmd, AllocationKind::Exact),
                Err(AllocationError::InvalidPattern),
                "fixture {cmd:?} must exercise hard_safety_floor InvalidPattern"
            );
            run_command_through_learning(
                &runtime,
                &errors,
                &config,
                cmd,
                "bash",
                &format!("session-unsupported-{i}"),
                "route-default",
            )
            .await;
        }

        // Oversized command (> 64 KiB) and out-of-bounds metadata must also return cleanly.
        let oversized = format!("echo {}", "a".repeat(70 * 1024));
        run_command_through_learning(
            &runtime,
            &errors,
            &config,
            &oversized,
            "bash",
            "session-oversized",
            "route-default",
        )
        .await;
        let long_session = "s".repeat(5000);
        run_command_through_learning(
            &runtime,
            &errors,
            &config,
            "echo valid-command",
            "bash",
            &long_session,
            "route-default",
        )
        .await;
        let long_route = "r".repeat(300);
        run_command_through_learning(
            &runtime,
            &errors,
            &config,
            "echo valid-command",
            "bash",
            "session-long-route",
            &long_route,
        )
        .await;

        let err_count = errors.lock().unwrap().len();
        assert_eq!(
            err_count,
            0,
            "unsupported shell syntax and out-of-bounds metadata must never emit allocations.learn_failed: {:?}",
            errors.lock().unwrap().all(0, 20)
        );

        // Normal learnable command STILL learns a candidate cleanly!
        run_command_through_learning(
            &runtime,
            &errors,
            &config,
            "git status --short",
            "bash",
            "session-learnable-1",
            "route-default",
        )
        .await;
        let doc = runtime.snapshot().await.snapshot.document;
        assert_eq!(doc.learning_candidates.len(), 1);
        assert_eq!(doc.learning_candidates[0].pattern, "git status --short");
        assert_eq!(errors.lock().unwrap().len(), 0);

        // Built-in hard safety floor command (`python3 -c ...`) STILL invokes
        // learn_from_judge (returns FloorBlocked cleanly without error).
        let floor_cmd = "python3 -c 'print(1)'";
        assert_eq!(
            mw_core::allocations::hard_safety_floor(floor_cmd, AllocationKind::Exact),
            Ok(true)
        );
        let view = runtime
            .capture_lookup_snapshot(&config.allocations)
            .await
            .unwrap()
            .expect("lookup snapshot");
        let floor_result = runtime
            .begin_evaluation()
            .await
            .unwrap()
            .learn_from_judge(
                &view,
                AllocationLearningInput {
                    command: floor_cmd,
                    tool_name: "bash",
                    route_scope: Some("route-default"),
                    context_scope: None,
                    verdict: AllocationVerdict::Allow,
                    confidence: 99,
                    risk_tier: 0,
                    header_session_id: Some("session-floor"),
                    rejudge: None,
                },
                chrono::Utc::now(),
            )
            .await
            .unwrap();
        assert_eq!(
            floor_result.outcome,
            AllocationLearningOutcome::FloorBlocked
        );
        run_command_through_learning(
            &runtime,
            &errors,
            &config,
            floor_cmd,
            "bash",
            "session-floor-2",
            "route-default",
        )
        .await;
        assert_eq!(errors.lock().unwrap().len(), 0);
    }

    #[tokio::test]
    async fn seeded_shell_syntax_learning_invariant_never_emits_spurious_learn_failed() {
        let config = smart_config();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let runtime = AllocationsRuntime::new(None, errors.clone());
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        runtime.commit_config(prepared).unwrap();

        let mut state: u64 = 0x5EED_0002_A110_C001u64;
        let mut next = || {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        let templates = [
            "for x in a b; do echo $x; done",
            "while false; do sleep 1; done",
            "if true; then ls; fi",
            "case foo in foo) echo ok ;; esac",
            "cat <(echo hi)",
            "git log -n 5",
            "cargo --version",
            "python3 -c 'print(1)'",
            "   ",
            "echo \"unterminated",
        ];
        for case in 0..40 {
            let cmd = templates[(next() as usize) % templates.len()];
            let session = if (next() % 10) == 0 {
                "x".repeat(4500)
            } else {
                format!("seeded-session-{case}")
            };
            let route = if (next() % 10) == 0 {
                " route-with-leading-space"
            } else {
                "seeded-route"
            };
            run_command_through_learning(&runtime, &errors, &config, cmd, "bash", &session, route)
                .await;
            assert_eq!(
                errors.lock().unwrap().len(),
                0,
                "seed=0x5EED_0002_A110_C001 case={case} cmd={cmd:?} route={route:?} emitted learn_failed"
            );
        }
    }

    #[tokio::test]
    async fn changed_file_rejudged_is_never_learned_by_smart_mode() {
        let config = smart_config();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let runtime = AllocationsRuntime::new(None, errors.clone());
        let prepared = runtime
            .prepare_config(config.allocations.clone(), chrono::Utc::now())
            .await
            .unwrap();
        runtime.commit_config(prepared).unwrap();

        let mut pipeline = SafetyPipeline::with_stages(
            FixedHeuristic(HeuristicVerdict::Flag("fixture-flag".into())),
            FixedJudge(allow_verdict()),
            Arbitrator,
            8,
        );
        pipeline.evaluation_origin = EvaluationOrigin::Runtime;
        pipeline.error_store = Some(errors.clone());
        pipeline.route_model = "route-default".into();
        let snapshot = runtime
            .capture_lookup_snapshot(&config.allocations)
            .await
            .unwrap();
        let permit = runtime.begin_evaluation().await.unwrap();
        let mut call = bash_tool("echo safe-rejudge-check");
        call.name = "bash".into();
        // Run with smart_mode=false to capture a real Evaluation without learning.
        let mut scoped = pipeline.scope_allocations(snapshot, Some(permit), false);
        let mut evaluation = scoped
            .evaluate_with_context("trace-rejudge-check", "sess-rejudge", &call, &config, None)
            .await;
        drop(scoped);
        assert!(evaluation.judge_verdict.is_some());
        assert_eq!(evaluation.final_action, FinalAction::Allow);
        evaluation.judge_verdict_source = Some(crate::judge_context::CHANGED_FILE_REJUDGED.into());

        // Passing the changed_file_rejudged evaluation into learn_allocation_from_evaluation
        // with smart_mode=true must never create or record an allocation.
        let snapshot2 = runtime
            .capture_lookup_snapshot(&config.allocations)
            .await
            .unwrap();
        let permit2 = runtime.begin_evaluation().await.unwrap();
        let mut scoped2 = pipeline.scope_allocations(snapshot2, Some(permit2), true);
        scoped2
            .learn_allocation_from_evaluation(
                &evaluation,
                "sess-rejudge",
                &config,
                true,
                EvaluationOrigin::Runtime,
                false,
            )
            .await;
        let snap = runtime.snapshot().await;
        assert!(
            snap.snapshot.document.learning_candidates.is_empty()
                && snap.snapshot.document.entries.is_empty(),
            "changed_file_rejudged must never create a learned allocation"
        );
    }
}
