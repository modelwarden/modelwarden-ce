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
    Withhold(StreamToolUpdate),
}

/// One item to evaluate through its views: its wire identity, its views,
/// whether its own completion arrived, and a `computer_call`'s policy input.
struct ItemUnderEvaluation<'a> {
    index: usize,
    call_id: &'a str,
    views: &'a builtin::ItemViews,
    item_done: bool,
    computer: Option<crate::computer_use::ComputerInput>,
}

/// One item's evaluation, combined (see [`StreamPipeline::evaluate_item_views`]).
struct EvaluatedItem {
    disposition: ItemDisposition,
    /// The first asking view's evaluation: an approval carries its verdict.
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
        let value = serde_json::from_str::<Value>(sse.data.trim()).ok()?;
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
        Some(BuiltinIndexFrame::Withhold(StreamToolUpdate {
            index,
            item_type,
            ..Default::default()
        }))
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
        let key = (index, call_id.to_string());
        let mut directives = crate::pipeline::BuiltinDirectives::new();
        directives.insert(
            key.clone(),
            crate::pipeline::BuiltinDirective {
                strengthen: views.precheck.clone(),
                record: None,
                computer,
            },
        );
        let mut timed_evaluations = Vec::with_capacity(views.calls.len());
        // The item with all its views is one request unit of its session,
        // taken after the allocation permit.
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
                    builtin::item_disposition(&views.parsed, &actions)
                };
                scope.flush_builtin_audit(&key, Some(&disposition)).await;
                Some(disposition)
            };
            (failure, outcome)
        };
        // Released once the item's rows are persisted, before any approval.
        drop(session_unit);
        let (None, Some(disposition)) = (allocation_failure, outcome) else {
            self.terminate_for_allocation(AllocationFailure::Observation);
            return None;
        };

        let view_count = timed_evaluations.len();
        let mut denied_views = 0u64;
        let mut fail_open = false;
        // The approval carries the first asking view's verdict.
        for timed in timed_evaluations {
            fail_open |= is_fail_open_judge_unavailable(&timed.evaluation, config);
            if matches!(timed.evaluation.final_action, FinalAction::Deny(_)) {
                denied_views += 1;
            }
            self.completed_evaluations.push(timed.evaluation);
        }
        // Rows and counters count each view ("each command"); there is one
        // disarm per item. An item awaiting approval is counted when its
        // approval resolves.
        match disposition {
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
            if !self.denial_recorded
                && let (Some(tracker), Some(scope_key)) =
                    (&self.session_denial_tracker, &self.denial_scope_key)
            {
                self.denial_recorded = true;
                let status = tracker.record_denial(
                    scope_key,
                    Some(&self.denial_turn_id),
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
            fail_open,
        })
    }

    /// Finalize one built-in item (§4 step 5): evaluate every view under the
    /// item's directive with its audit rows deferred, combine the verdicts,
    /// persist the rows with their stamps, and release only synthesized frames
    /// of the evaluated item or its replacement. An Ask goes to `handle_ask`
    /// with the item-level call when the approval flow is active,
    /// else it folds like a function call's Ask.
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
        // The evaluation input is the terminal item, else the `done` item; an
        // entry with neither, or whose identity changed, is removed through one
        // malformed view.
        let views = match partial.builtin_kind {
            _ if partial.identity_conflict => builtin::unparsable_views(
                index,
                &call_id,
                &item_type,
                &item,
                builtin::IDENTITY_CONFLICT,
                "the item changed type, kind or call ID while streaming",
            ),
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
        // A `computer_call` carries its action and the text typed before it
        // (§8); the stream's typed buffer then moves past this action.
        let computer = (partial.builtin_kind == Some(builtin::ItemKind::Computer))
            .then(|| self.computer_input(&item, &views, request_body))
            .flatten();

        let Some(EvaluatedItem {
            disposition,
            fail_open,
        }) = self
            .evaluate_item_views(
                ItemUnderEvaluation {
                    index,
                    call_id: &call_id,
                    views: &views,
                    item_done: partial.item_done,
                    computer,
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
                (
                    item.clone(),
                    false,
                    Self::builtin_item_lifecycle(index, &item),
                )
            }
            ItemDisposition::Disarm(reason) => {
                self.emit_replacement(index, &item, &item_type, reason)
            }
            ItemDisposition::FoldAsk => {
                self.emit_replacement(index, &item, &item_type, ASK_BLOCK_REASON)
            }

            ItemDisposition::Remove(code) => {
                tracing::warn!(
                    session_id = %self.session_id,
                    notice = %builtin::removal_notice(&item_type),
                    reason = %code,
                    "removed a built-in item that could not be safety-checked"
                );
                let (delivered, output) = Self::builtin_removal(index, &item_type);
                (delivered, true, output)
            }
        };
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
            fail_open,
        }) = self
            .evaluate_item_views(
                ItemUnderEvaluation {
                    index,
                    call_id: &tool_call.call_id,
                    views: &views,
                    item_done: partial.item_done,
                    computer: None,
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
            ItemDisposition::FoldAsk => FinalAction::Ask,
            ItemDisposition::Remove(code) => FinalAction::Deny(code.clone()),
        };
        self.responses_item_actions
            .insert((index, tool_call.call_id.clone()), item_action);
        match disposition {
            ItemDisposition::Deliver => {
                if fail_open {
                    // As for any allowed Responses call: one banner at the
                    // successful terminal.
                    self.responses_judge_unavailable_pending =
                        self.responses_judge_unavailable_notice.is_none();
                }
                partial.raw_bytes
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

            ItemDisposition::Remove(code) => {
                let notice = builtin::removal_notice(builtin::CODEX_PATCH_TOOL);
                tracing::warn!(
                    session_id = %self.session_id,
                    notice = %notice,
                    reason = %code,
                    "removed a built-in item that could not be safety-checked"
                );
                let (output, message) = Self::responses_message_lifecycle(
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

    /// The computer-use input of a streamed `computer_call`: the typed
    /// buffer starts from the request history (or the session tracker) on
    /// the stream's first computer action and follows each action after.
    fn computer_input(
        &mut self,
        item: &Value,
        views: &builtin::ItemViews,
        request_body: Option<&Value>,
    ) -> Option<crate::computer_use::ComputerInput> {
        let explicit_session = self
            .allocation_session_explicit
            .then(|| self.session_id.clone());
        let mut buffer = self.computer_buffer.take().unwrap_or_else(|| {
            crate::computer_use::buffer_from_request(request_body, explicit_session.as_deref())
        });
        let action = (views.parsed == builtin::Parsed::Ok)
            .then(|| crate::computer_use::openai_action(item).ok())
            .flatten();
        let input = action.map(|action| {
            let before = buffer.clone();
            buffer.apply(&action);
            crate::computer_use::ComputerInput {
                action,
                buffer: before,
            }
        });
        if input.is_none() {
            buffer = crate::computer_use::TypedBuffer::unknown();
        }
        if let Some(session) = &explicit_session {
            crate::computer_use::remember(session, &buffer);
        }
        self.computer_buffer = Some(buffer);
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

    /// Refuse a finalized built-in item after its Ask (deny, expiry, queue
    /// receipt, fold): synthesized frames of its inert same-type replacement
    /// carrying `reason`, recorded for the terminal snapshot.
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

    /// The inert same-type replacement, or a removal when the kind has
    /// none. Pure: the notice text (if any) is returned for the caller to
    /// emit.
    fn builtin_replacement(
        &self,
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
                let output = Self::builtin_item_lifecycle(index, &replacement);
                (replacement, false, output, None)
            }
            Some(builtin::Replacement::ItemWithNotice(replacement, text)) => {
                let output = Self::builtin_item_lifecycle(index, &replacement);
                (replacement, false, output, Some(text))
            }
            // No inert form and no declared shell (an `apply_patch_call`):
            // the reason as a completed message at the item's index.
            Some(builtin::Replacement::Message(text)) => {
                let (output, message) = Self::responses_message_lifecycle(
                    index,
                    &format!("msg_mw_blocked_{index}"),
                    &text,
                );
                (message, true, output, None)
            }
            None => {
                let (delivered, output) = Self::builtin_removal(index, item_type);
                (delivered, true, output, None)
            }
        }
    }

    /// Synthesized `added` + `done` frames of one item (§4 step 5e). The
    /// upstream bytes of the item are never forwarded.
    fn builtin_item_lifecycle(index: usize, item: &Value) -> Vec<u8> {
        let mut opening = item.clone();
        if let Some(object) = opening.as_object_mut() {
            object.insert("status".into(), json!("in_progress"));
        }
        let added =
            json!({"type":"response.output_item.added","output_index":index,"item":opening});
        let done = json!({"type":"response.output_item.done","output_index":index,"item":item});
        format!(
            "event: response.output_item.added\ndata: {added}\n\nevent: response.output_item.done\ndata: {done}\n\n"
        )
        .into_bytes()
    }

    /// A removed item is replaced by a completed notice message at its index.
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
