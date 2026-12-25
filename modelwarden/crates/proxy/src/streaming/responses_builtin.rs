//! Native Responses built-in action items (`local_shell_call`, `shell_call`,
//! unknown client-executed types) on the streaming path (plan
//! `builtin-action-items-and-computer-use` r4 §4 and §7, slices S1a and S1b).
//!
//! Complete-item identity: the item a client receives is exactly the item that
//! was evaluated, or its replacement; no other bytes of that item reach the
//! client; an item without a complete evaluated form is removed.
use super::*;
use crate::builtin_items::{self as builtin, ItemDisposition};

/// What happens to one Responses frame at a built-in item's output index.
pub(super) enum BuiltinIndexFrame {
    /// Upstream failed after the item was cleared (m3): drop the frame.
    Drop,
    /// Withhold the frame inside the pending item (step 2): its bytes count
    /// against the budgets and are never forwarded.
    Withhold(Box<StreamToolUpdate>),
}

/// One item to evaluate through its views: its wire identity, its views,
/// whether its own completion arrived, and a `computer_call`'s policy input.
struct ItemUnderEvaluation<'a> {
    index: usize,
    call_id: &'a str,
    views: &'a builtin::ItemViews,
    item_done: bool,
    computer: Option<crate::computer_use::ComputerInput>,
    computer_state: Option<crate::computer_use::ComputerUseSessionState>,
}

/// One item's evaluation, combined (see [`StreamPipeline::evaluate_item_views`]).
struct EvaluatedItem {
    disposition: ItemDisposition,
    view_count: usize,
    /// The first asking view's evaluation: an approval carries its verdict.
    asking_evaluation: Option<Evaluation>,
    /// Every view's repeat floor outcome: the item's one card registers with
    /// all of them (judge-repeat-floor.md r7).
    view_floors: Vec<mw_core::repeat_floor::RepeatFloorOutcome>,
    /// An allowed view passed on a fail-open judge outage.
    fail_open: bool,
}

impl StreamPipeline {
    /// Classify a Responses frame against the pending built-in items (§4
    /// steps 1-2). `None` lets the frame take the ordinary path. Item frames
    /// (`response.output_item.added`/`.done`, by data type) of a predicate
    /// item are parsed (step 1); any other frame at a pending built-in index
    /// is withheld, and an item frame of another, non-evaluated type marks an
    /// identity conflict. The terminal snapshot names no output index and is
    /// never withheld here.
    pub(super) fn builtin_index_frame(
        &self,
        raw_event: &[u8],
        failed: bool,
    ) -> Option<BuiltinIndexFrame> {
        let watching = if failed {
            !self.failed_builtin_indexes.is_empty()
        } else {
            self.pending
                .values()
                .any(PartialToolCall::is_builtin_involved)
        };
        if !watching {
            return None;
        }
        let sse = parse_sse(raw_event)?;
        let value = crate::providers::parse_json_value_checking_tool_dups(sse.data.trim()).ok()?;
        let index = crate::stream_events::responses_event_output_index(&value)?;
        if failed {
            return self
                .failed_builtin_indexes
                .contains(&index)
                .then_some(BuiltinIndexFrame::Drop);
        }
        if !self
            .pending
            .get(&index)
            .is_some_and(PartialToolCall::is_builtin_involved)
        {
            return None;
        }
        let data_type = value
            .get("type")
            .and_then(Value::as_str)
            .or(sse.event.as_deref());
        let item_frame = matches!(
            data_type,
            Some("response.output_item.added" | "response.output_item.done")
        );
        let item_type = match value.get("item").filter(|_| item_frame) {
            Some(item) if builtin::is_client_executed_item(item) => return None,
            Some(item) => Some(builtin::item_type(item).to_string()),
            None => None,
        };
        Some(BuiltinIndexFrame::Withhold(Box::new(StreamToolUpdate {
            index,
            item_type,
            ..Default::default()
        })))
    }

    /// Evaluate one item's views under its directive (§4 step 5, S1a-S2):
    /// the rows are deferred and persisted with the item's stamp, the
    /// verdicts combine worst-of, and the per-view counters and the denial
    /// tracker are updated. `None` when the allocation stage failed (the
    /// stream is terminated).
    async fn evaluate_item_views(
        &mut self,
        item: ItemUnderEvaluation<'_>,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Option<EvaluatedItem> {
        let ItemUnderEvaluation {
            index,
            call_id,
            views,
            item_done,
            computer,
            computer_state,
        } = item;
        if let Some(judge_concurrency) = &self.judge_concurrency {
            self.safety
                .as_mut()
                .unwrap()
                .set_judge_concurrency(judge_concurrency.clone());
        }
        let (allocation_snapshot, allocation_permit) = match self.allocation_view.clone() {
            Some(view) => {
                let snapshot = view.snapshot();
                match view.begin_evaluation().await {
                    Ok(permit) => (Some(snapshot), Some(permit)),
                    Err(error) => {
                        self.terminate_for_allocation(AllocationFailure::Admission(error));
                        return None;
                    }
                }
            }
            None => (None, None),
        };
        // Decided before the rows are persisted: their stamps depend on it.
        let approvals_active = self.ask_blocking_enabled(config)
            && self.approvals.is_some()
            && crate::approvals::approvals_snapshot(config).mode
                != mw_core::config::ApprovalsMode::Off;
        let key = (index, call_id.to_string());
        let mut directives = crate::pipeline::BuiltinDirectives::new();
        directives.insert(
            key.clone(),
            crate::pipeline::BuiltinDirective {
                strengthen: views.precheck.clone(),
                record: None,
                computer,
                computer_state,
            },
        );
        let mut timed_evaluations = Vec::with_capacity(views.calls.len());
        // The item with all its views is one request unit of its session
        // (S9b, S-6), taken after the allocation permit (S-7).
        let session_unit = match self.session_gate() {
            Some(gate) => Some(gate.lock_owned().await),
            None => None,
        };
        let (allocation_failure, outcome) = {
            let mut safety = SalvageMark::new(
                self.safety.as_mut().unwrap(),
                self.salvaging_at_stream_end && !item_done,
            );
            let mut scoped = safety.scope_allocations(
                allocation_snapshot,
                allocation_permit,
                self.allocation_session_explicit,
            );
            // The scope restores the directives and, if this future is
            // dropped mid-item, persists the deferred rows stamped
            // `item_not_delivered` (§2D guard drop).
            let mut scope = scoped.scope_builtin_items(directives);
            scope.set_defer_builtin_file_leases(true);
            for call in &views.calls {
                let timed = scope
                    .evaluate_with_context_timed(
                        &self.trace_id,
                        &self.session_id,
                        call,
                        config,
                        request_body,
                    )
                    .await;
                timed_evaluations.push(timed);
                if scope.allocation_failure().is_some() {
                    break;
                }
            }
            let failure = scope.allocation_failure();
            let outcome = if failure.is_some() {
                None
            } else {
                let actions = timed_evaluations
                    .iter()
                    .map(|timed| timed.evaluation.final_action.clone())
                    .collect::<Vec<_>>();
                let disposition = if actions.len() < views.calls.len() {
                    ItemDisposition::Remove(builtin::NOT_EVALUATED.into())
                } else {
                    builtin::item_disposition(&views.parsed, &actions, approvals_active)
                };
                if !matches!(disposition, ItemDisposition::Remove(_)) {
                    for (call, timed) in views.calls.iter().zip(&timed_evaluations) {
                        if !matches!(timed.evaluation.final_action, FinalAction::Deny(_)) {
                            scope.record_batch_overlay_effect(call, config);
                        }
                    }
                }
                let salvage_incomplete =
                    self.salvaging_at_stream_end && !item_done && !self.terminal_marker_seen;
                if !salvage_incomplete {
                    let any_offline = timed_evaluations.iter().any(|timed| {
                        timed.evaluation.judge_skip_reason.as_deref() == Some("session_offline")
                    });
                    scope.commit_builtin_file_leases(
                        config,
                        &self.session_id,
                        &views.calls,
                        any_offline,
                        &disposition,
                    );
                }
                let stages = scope.flush_builtin_audit(&key, Some(&disposition)).await;
                Some((disposition, stages))
            };
            (failure, outcome)
        };
        // Released once the item's rows are persisted, before any approval.
        drop(session_unit);
        let (None, Some((disposition, mut audit_stages))) = (allocation_failure, outcome) else {
            self.terminate_for_allocation(AllocationFailure::Observation);
            return None;
        };

        let view_count = timed_evaluations.len();
        let mut denied_views = 0u64;
        let mut strike_bearing_denied_views = 0u64;
        let mut fail_open = false;
        // The approval carries the first asking view's verdict (§7).
        let asking_evaluation = timed_evaluations
            .iter()
            .find(|timed| timed.evaluation.final_action == FinalAction::Ask)
            .map(|timed| timed.evaluation.clone());
        let view_floors = timed_evaluations
            .iter()
            .filter_map(|timed| timed.evaluation.repeat_floor.clone())
            .collect();
        let mut combined_dedup_key: Option<Option<String>> = None;
        for (position, timed) in timed_evaluations.into_iter().enumerate() {
            fail_open |= is_fail_open_judge_unavailable(&timed.evaluation, config);
            if matches!(timed.evaluation.final_action, FinalAction::Deny(_)) {
                denied_views += 1;
                if !timed.evaluation.is_denial_strike_neutral() {
                    strike_bearing_denied_views += 1;
                    let key = timed.evaluation.chain_denial_strike_key();
                    combined_dedup_key = match combined_dedup_key {
                        None => Some(key),
                        Some(prev) if prev == key => Some(prev),
                        Some(_) => Some(None),
                    };
                }
            }
            let mut stages = timed.stages;
            if position + 1 == view_count {
                stages.append(&mut audit_stages);
            }
            self.completed_trace_stages.push(stages);
            self.completed_evaluations.push(timed.evaluation);
        }
        // Rows and counters count each view ("each command"); there is one
        // disarm per item. An item awaiting approval is counted when its
        // approval resolves.
        match disposition {
            ItemDisposition::AwaitApproval => {}
            ItemDisposition::Deliver => {
                self.tool_calls_attempted += view_count;
                self.tool_calls_allowed += view_count;
            }
            _ => {
                self.tool_calls_attempted += view_count;
                self.tool_calls_blocked += view_count;
                self.tool_calls_disarmed += 1;
            }
        }
        if denied_views > 0 {
            if let Some(counter) = &self.total_blocks {
                counter.fetch_add(denied_views, Ordering::Relaxed);
            }
            // Capacity, kill-switch, deadline, and external `judge_unavailable`
            // denials are strike-neutral for `SessionDenialTracker` (Antinomy #002 Bug #8 / BUG-019-08).
            if strike_bearing_denied_views > 0
                && let (Some(tracker), Some(scope_key)) =
                    (&self.session_denial_tracker, &self.denial_scope_key)
            {
                self.denial_recorded = true;
                let status = tracker.record_denial_with_dedup(
                    scope_key,
                    Some(&self.denial_turn_id),
                    combined_dedup_key.flatten().as_deref(),
                    self.denial_threshold,
                    self.denial_is_explicit,
                );
                if status.is_limit_exceeded() {
                    self.terminated_for_denials = true;
                }
            }
        }

        Some(EvaluatedItem {
            disposition,
            view_count,
            asking_evaluation,
            view_floors,
            fail_open,
        })
    }

    /// Finalize one built-in item (§4 step 5): evaluate every view under the
    /// item's directive with its audit rows deferred, combine the verdicts,
    /// persist the rows with their stamps, and release only synthesized
    /// frames of the evaluated item or its replacement (B1.4). An Ask goes to
    /// `handle_ask` with the item-level call when the approval flow is
    /// active (§7, S1b), else it folds like a function call's Ask.
    pub(super) async fn finalize_builtin_item(
        &mut self,
        index: usize,
        partial: PartialToolCall,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let item = partial.initial_arguments.clone().unwrap_or(Value::Null);
        let item_type = partial
            .item_type
            .clone()
            .unwrap_or_else(|| builtin::item_type(&item).to_string());
        let call_id = partial
            .call_id
            .clone()
            .unwrap_or_else(|| builtin::item_call_id(index, &item));
        // The evaluation input is the terminal item, else the `done` item
        // (B1.3); an entry with neither, or whose identity changed, is
        // removed through one malformed view.
        let views = match partial.builtin_kind {
            _ if partial.identity_conflict || partial.protocol_conflict.is_some() => {
                builtin::unparsable_views(
                    index,
                    &call_id,
                    &item_type,
                    &item,
                    builtin::IDENTITY_CONFLICT,
                    partial
                        .protocol_conflict
                        .as_deref()
                        .unwrap_or("the item changed type, kind or call ID while streaming"),
                )
            }
            _ if !partial.item_done => builtin::unparsable_views(
                index,
                &call_id,
                &item_type,
                &item,
                builtin::INCOMPLETE,
                "the item never completed (no done item and no terminal item)",
            ),
            Some(kind) => builtin::item_views(kind, index, &call_id, &item),
            None => builtin::unparsable_views(
                index,
                &call_id,
                &item_type,
                &item,
                builtin::UNPARSABLE,
                "the item has no built-in kind",
            ),
        };
        // A `computer_call` carries its action, typed buffer, and NOCA
        // observation state (§8, `#21`); the stream's state then moves past it.
        let (computer, computer_state) =
            if partial.builtin_kind == Some(builtin::ItemKind::Computer) {
                match self.computer_input(&item, &views, request_body) {
                    Some((input, state)) => (Some(input), Some(state)),
                    None => (None, None),
                }
            } else {
                (None, None)
            };

        let Some(EvaluatedItem {
            disposition,
            view_count,
            asking_evaluation,
            view_floors,
            fail_open,
        }) = self
            .evaluate_item_views(
                ItemUnderEvaluation {
                    index,
                    call_id: &call_id,
                    views: &views,
                    item_done: partial.item_done,
                    computer,
                    computer_state,
                },
                config,
                request_body,
            )
            .await
        else {
            return Vec::new();
        };

        let (delivered, removed, output) = match &disposition {
            ItemDisposition::Deliver => {
                if fail_open {
                    // One banner per response, at the successful terminal.
                    self.responses_judge_unavailable_pending =
                        self.responses_judge_unavailable_notice.is_none();
                }
                let lifecycle = self.builtin_item_lifecycle_sequenced(index, &item);
                (
                    item.clone(),
                    false,
                    self.filter_complete_tool_bytes(lifecycle),
                )
            }
            ItemDisposition::Disarm(reason) => {
                let mut prefix = self.flush_outbound_dlp();
                let (delivered, removed, replacement) =
                    self.emit_replacement(index, &item, &item_type, reason);
                prefix.extend(replacement);
                (delivered, removed, prefix)
            }
            ItemDisposition::FoldAsk => {
                let mut prefix = self.flush_outbound_dlp();
                let (delivered, removed, replacement) =
                    self.emit_replacement(index, &item, &item_type, ASK_BLOCK_REASON);
                prefix.extend(replacement);
                (delivered, removed, prefix)
            }
            ItemDisposition::AwaitApproval => {
                let (Some(item_call), Some(evaluation)) =
                    (builtin::item_level_call(&views), asking_evaluation)
                else {
                    // Unreachable for a parsed item with an asking view; fail
                    // closed all the same.
                    self.tool_calls_attempted += view_count;
                    self.tool_calls_blocked += view_count;
                    self.tool_calls_disarmed += 1;
                    let mut prefix = self.flush_outbound_dlp();
                    let (delivered, output) = self.builtin_removal_sequenced(index, &item_type);
                    self.record_builtin_outcome(index, call_id, item_type, item, delivered, true);
                    prefix.extend(output);
                    return prefix;
                };
                // Until the approval resolves, the outcome is the Ask
                // placeholder: a terminal snapshot never carries the item.
                // Pure: no frames and no notice are emitted for it.
                let (placeholder, removed, _, _) =
                    self.builtin_replacement(index, &item, &item_type, ASK_BLOCK_REASON);
                let held = PartialToolCall {
                    arguments_are_text: false,
                    raw_bytes: self.builtin_item_lifecycle_sequenced(index, &item),
                    ..partial
                };
                self.record_builtin_outcome(index, call_id, item_type, item, placeholder, removed);
                // The approval records the item-level call, as the buffered
                // approvals step does; the verdict is the first asking view's.
                let item_evaluation = Evaluation {
                    repeat_floor: None,
                    tool_call: item_call.clone(),
                    ..evaluation
                };
                return self
                    .handle_ask(
                        index,
                        &item_call,
                        &item_evaluation,
                        held,
                        config,
                        request_body,
                        view_count,
                        &view_floors,
                    )
                    .await;
            }
            ItemDisposition::Remove(code) => {
                tracing::warn!(
                    session_id = %self.session_id,
                    notice = %builtin::removal_notice(&item_type),
                    reason = %code,
                    "removed a built-in item that could not be safety-checked"
                );
                let mut prefix = self.flush_outbound_dlp();
                let (delivered, output) = self.builtin_removal_sequenced(index, &item_type);
                prefix.extend(output);
                (delivered, true, prefix)
            }
        };
        self.responses_finalized_indexes.insert(index);
        self.record_builtin_outcome(index, call_id, item_type, item, delivered, removed);
        output
    }

    /// Finalize Codex's freeform `apply_patch` call (§3, OQ11, S2). It keeps
    /// the custom tool's wire path: the original frames on Allow, today's
    /// custom-tool refusal (`emit_disarmed_tool_delta`) on Deny or a folded
    /// Ask, `handle_ask` with the original call on an Ask. Only its
    /// evaluation changes: the call itself plus one view per file, combined
    /// worst-of. A patch Codex's parser rejects is removed with a notice.
    pub(super) async fn finalize_codex_patch(
        &mut self,
        index: usize,
        partial: PartialToolCall,
        tool_call: ToolCall,
        config: &ModelWardenConfig,
        request_body: Option<&Value>,
    ) -> Vec<u8> {
        let input = match &tool_call.arguments {
            Value::String(input) => input.clone(),
            other => other.to_string(),
        };
        let views = builtin::codex_patch_views(index, &tool_call.call_id, &input);
        let Some(EvaluatedItem {
            disposition,
            view_count,
            asking_evaluation,
            view_floors,
            fail_open,
        }) = self
            .evaluate_item_views(
                ItemUnderEvaluation {
                    index,
                    call_id: &tool_call.call_id,
                    views: &views,
                    item_done: partial.item_done,
                    computer: None,
                    computer_state: None,
                },
                config,
                request_body,
            )
            .await
        else {
            return Vec::new();
        };
        // The terminal snapshot writes this call from the item's verdict.
        let item_action = match &disposition {
            ItemDisposition::Deliver => FinalAction::Allow,
            ItemDisposition::Disarm(reason) => FinalAction::Deny(reason.clone()),
            ItemDisposition::FoldAsk | ItemDisposition::AwaitApproval => FinalAction::Ask,
            ItemDisposition::Remove(code) => FinalAction::Deny(code.clone()),
        };
        self.responses_finalized_indexes.insert(index);
        self.responses_item_actions
            .insert((index, tool_call.call_id.clone()), item_action);
        if self.salvaging_at_stream_end && !partial.item_done && !self.terminal_marker_seen {
            self.abrupt_eof_disarmed = true;
            let reason = match &disposition {
                ItemDisposition::Disarm(r) => r.clone(),
                _ => "stream ended before tool call completed".to_string(),
            };
            return self.emit_disarmed_tool_delta(
                index,
                Some(&tool_call.call_id),
                &tool_call.name,
                &reason,
                partial.arguments_are_text,
            );
        }
        match disposition {
            ItemDisposition::Deliver => {
                if fail_open {
                    // As for any allowed Responses call: one banner at the
                    // successful terminal.
                    self.responses_judge_unavailable_pending =
                        self.responses_judge_unavailable_notice.is_none();
                }
                let frames = self.synthesize_allowed_tool_frames(index, &tool_call, &partial);
                self.filter_complete_tool_bytes(frames)
            }
            ItemDisposition::Disarm(reason) => self.emit_disarmed_tool_delta(
                index,
                Some(&tool_call.call_id),
                &tool_call.name,
                &reason,
                partial.arguments_are_text,
            ),
            ItemDisposition::FoldAsk => self.emit_disarmed_tool_delta(
                index,
                Some(&tool_call.call_id),
                &tool_call.name,
                ASK_BLOCK_REASON,
                partial.arguments_are_text,
            ),
            ItemDisposition::AwaitApproval => {
                let Some(evaluation) = asking_evaluation else {
                    // Unreachable: an awaiting item has an asking view.
                    self.tool_calls_attempted += view_count;
                    self.tool_calls_blocked += view_count;
                    self.tool_calls_disarmed += 1;
                    return self.emit_disarmed_tool_delta(
                        index,
                        Some(&tool_call.call_id),
                        &tool_call.name,
                        ASK_BLOCK_REASON,
                        partial.arguments_are_text,
                    );
                };
                // The approval is the call itself (the patch text), as the
                // hook path registers it; the verdict is the asking view's.
                let item_evaluation = Evaluation {
                    repeat_floor: None,
                    tool_call: tool_call.clone(),
                    ..evaluation
                };
                self.handle_ask(
                    index,
                    &tool_call,
                    &item_evaluation,
                    partial,
                    config,
                    request_body,
                    view_count,
                    &view_floors,
                )
                .await
            }
            ItemDisposition::Remove(code) => {
                let notice = builtin::removal_notice(builtin::CODEX_PATCH_TOOL);
                tracing::warn!(
                    session_id = %self.session_id,
                    notice = %notice,
                    reason = %code,
                    "removed a built-in item that could not be safety-checked"
                );
                let (output, message) = self.responses_message_lifecycle_sequenced(
                    index,
                    &format!("msg_mw_removed_{index}"),
                    &notice,
                );
                self.responses_disarmed_calls
                    .insert((index, tool_call.call_id.clone()), message);
                output
            }
        }
    }

    /// The computer-use input of a streamed `computer_call` (§8): the typed
    /// buffer starts from the request history (or the session tracker) on
    /// the stream's first computer action and follows each action after.
    fn computer_input(
        &mut self,
        item: &Value,
        views: &builtin::ItemViews,
        request_body: Option<&Value>,
    ) -> Option<(
        crate::computer_use::ComputerInput,
        crate::computer_use::ComputerUseSessionState,
    )> {
        let explicit_session = self
            .allocation_session_explicit
            .then(|| self.session_id.clone());
        let principal = self
            .safety
            .as_ref()
            .and_then(|safety| safety.authenticated_principal())
            .map(str::to_owned);
        let mut state = self.computer_state.take().unwrap_or_else(|| {
            crate::computer_use::session_state_from_request(
                &mw_core::types::ProviderFormat::OpenAIResponses,
                request_body,
                principal.as_deref(),
                explicit_session.as_deref(),
            )
        });
        let action = (views.parsed == builtin::Parsed::Ok)
            .then(|| crate::computer_use::openai_action(item).ok())
            .flatten();
        let input = action.map(|action| {
            let before_state = state.clone();
            let before_buffer = before_state.typed_buffer.clone();
            state.apply_action(&action, false);
            (
                crate::computer_use::ComputerInput {
                    action,
                    buffer: before_buffer,
                },
                before_state,
            )
        });
        if input.is_none() {
            state.typed_buffer = crate::computer_use::TypedBuffer::unknown();
        }
        if let Some(session) = &explicit_session {
            crate::computer_use::remember_session_state_scoped(
                principal.as_deref(),
                session,
                &state,
            );
        }
        self.computer_state = Some(state);
        input
    }

    fn record_builtin_outcome(
        &mut self,
        index: usize,
        call_id: String,
        item_type: String,
        evaluated_item: Value,
        delivered: Value,
        removed: bool,
    ) {
        self.responses_builtin_outcomes.insert(
            index,
            BuiltinOutcome {
                call_id,
                item_type,
                evaluated_item,
                delivered,
                removed,
            },
        );
    }

    /// Whether `(index, call_id)` is a finalized built-in item.
    pub(super) fn has_builtin_outcome(&self, index: usize, call_id: &str) -> bool {
        self.responses_builtin_outcomes
            .get(&index)
            .is_some_and(|outcome| outcome.call_id == call_id)
    }

    /// An approved built-in item (§7): the terminal snapshot carries the
    /// evaluated item, whose synthesized frames were released.
    pub(super) fn release_builtin_outcome(&mut self, index: usize, call_id: &str) {
        if let Some(outcome) = self
            .responses_builtin_outcomes
            .get_mut(&index)
            .filter(|outcome| outcome.call_id == call_id)
        {
            outcome.delivered = outcome.evaluated_item.clone();
            outcome.removed = false;
        }
    }

    /// Refuse a finalized built-in item after its Ask (deny, expiry, queue
    /// receipt, fold): synthesized frames of its inert same-type replacement
    /// carrying `reason`, recorded for the terminal snapshot (§6, §7).
    pub(super) fn emit_builtin_replacement(&mut self, index: usize, reason: &str) -> Vec<u8> {
        let Some(outcome) = self.responses_builtin_outcomes.get(&index).cloned() else {
            return Vec::new();
        };
        let (delivered, removed, output) =
            self.emit_replacement(index, &outcome.evaluated_item, &outcome.item_type, reason);
        self.record_builtin_outcome(
            index,
            outcome.call_id,
            outcome.item_type,
            outcome.evaluated_item,
            delivered,
            removed,
        );
        output
    }

    /// The replacement's frames, plus its notice message at the next free
    /// index when it has one (a `computer_call` screenshot, §6).
    fn emit_replacement(
        &mut self,
        index: usize,
        item: &Value,
        item_type: &str,
        reason: &str,
    ) -> (Value, bool, Vec<u8>) {
        let (delivered, removed, mut output, notice) =
            self.builtin_replacement(index, item, item_type, reason);
        if let Some(text) = notice {
            output.extend(self.responses_inline_notice(&text));
        }
        (delivered, removed, output)
    }

    /// The inert same-type replacement (§6), or a removal when the kind has
    /// none. Pure: the notice text (if any) is returned for the caller to
    /// emit.
    fn builtin_replacement(
        &mut self,
        index: usize,
        item: &Value,
        item_type: &str,
        reason: &str,
    ) -> (Value, bool, Vec<u8>, Option<String>) {
        let call_id = builtin::item_call_id(index, item);
        match builtin::disarmed_replacement(
            item,
            &call_id,
            reason,
            self.available_shell_tool.as_deref(),
        ) {
            Some(builtin::Replacement::Item(replacement)) => {
                let output = self.builtin_item_lifecycle_sequenced(index, &replacement);
                (replacement, false, output, None)
            }
            Some(builtin::Replacement::ItemWithNotice(replacement, text)) => {
                let output = self.builtin_item_lifecycle_sequenced(index, &replacement);
                (replacement, false, output, Some(text))
            }
            // No inert form and no declared shell (an `apply_patch_call`):
            // the reason as a completed message at the item's index.
            Some(builtin::Replacement::Message(text)) => {
                let (output, message) = self.responses_message_lifecycle_sequenced(
                    index,
                    &format!("msg_mw_blocked_{index}"),
                    &text,
                );
                (message, true, output, None)
            }
            None => {
                let (delivered, output) = self.builtin_removal_sequenced(index, item_type);
                (delivered, true, output, None)
            }
        }
    }

    /// Synthesized `added` + `done` frames of one item with monotonic
    /// `sequence_number`s (§4 step 5e, Bug 13).
    fn builtin_item_lifecycle_sequenced(&mut self, index: usize, item: &Value) -> Vec<u8> {
        let mut opening = item.clone();
        if let Some(object) = opening.as_object_mut() {
            object.insert("status".into(), json!("in_progress"));
        }
        let seq_added = self.next_responses_sequence();
        let seq_done = self.next_responses_sequence();
        let added = json!({
            "type": "response.output_item.added",
            "sequence_number": seq_added,
            "output_index": index,
            "item": opening
        });
        let done = json!({
            "type": "response.output_item.done",
            "sequence_number": seq_done,
            "output_index": index,
            "item": item
        });
        format!(
            "event: response.output_item.added\ndata: {added}\n\nevent: response.output_item.done\ndata: {done}\n\n"
        )
        .into_bytes()
    }

    /// A removed item is replaced by a completed notice message at its index.
    fn builtin_removal_sequenced(&mut self, index: usize, item_type: &str) -> (Value, Vec<u8>) {
        let (output, notice) = self.responses_message_lifecycle_sequenced(
            index,
            &format!("msg_mw_removed_{index}"),
            &builtin::removal_notice(item_type),
        );
        (notice, output)
    }

    /// Pure removal message helper for terminal snapshot rewriting.
    fn builtin_removal(index: usize, item_type: &str) -> (Value, Vec<u8>) {
        let (output, notice) = Self::responses_message_lifecycle(
            index,
            &format!("msg_mw_removed_{index}"),
            &builtin::removal_notice(item_type),
        );
        (notice, output)
    }

    /// The terminal snapshot entry at `index` when a built-in item is
    /// involved there (N1): routed by index, never by the terminal item's own
    /// type. An index with an outcome is written from it: the evaluated item
    /// or its replacement when the terminal item is the evaluated item
    /// (canonically, ignoring `status`), else the removal notice. A landed
    /// built-in terminal item with no outcome is written as removed. `None`
    /// keeps the ordinary path (`function_call`, `custom_tool_call`,
    /// `KnownDeferred` and every other item without built-in involvement).
    pub(super) fn builtin_terminal_item(&self, index: usize, item: &Value) -> Option<Value> {
        let outcome = self.responses_builtin_outcomes.get(&index);
        if outcome.is_none() && builtin::landed_builtin_kind(item).is_none() {
            return None;
        }
        let removed_notice = |item_type: &str| Self::builtin_removal(index, item_type).0;
        Some(match outcome {
            Some(outcome) if outcome.removed => outcome.delivered.clone(),
            Some(outcome)
                if builtin::item_type(item) == outcome.item_type
                    && builtin::item_call_id(index, item) == outcome.call_id
                    && builtin::same_item_ignoring_status(item, &outcome.evaluated_item) =>
            {
                outcome.delivered.clone()
            }
            Some(outcome) => removed_notice(&outcome.item_type),
            None => removed_notice(builtin::item_type(item)),
        })
    }
}
