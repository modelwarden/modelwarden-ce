//! Reconcile native Responses terminal snapshots with the evaluated tool stream.
use super::*;

impl StreamPipeline {
    pub(super) fn observe_responses_output_position(&mut self, raw_event: &[u8]) {
        let Some(sse) = parse_sse(raw_event) else {
            return;
        };
        let Ok(value) = serde_json::from_str::<Value>(&sse.data) else {
            return;
        };
        if let Some(seq) = value.get("sequence_number").and_then(Value::as_u64) {
            self.observe_responses_sequence(seq);
        }
        let Some(index) = value.get("output_index") else {
            return;
        };
        let high_water = index
            .as_u64()
            .and_then(|index| usize::try_from(index).ok())
            .and_then(|index| index.checked_add(1));
        self.responses_observed_output_high_water =
            match (self.responses_observed_output_high_water, high_water) {
                (Some(previous), Some(current)) => Some(previous.max(current)),
                _ => None,
            };
    }

    pub(super) fn buffer_responses_terminal_tools(
        &mut self,
        raw_event: &[u8],
        sequence: u64,
    ) -> Result<(), BufferLimitExceeded> {
        let Some(sse) = parse_sse(raw_event) else {
            return Ok(());
        };
        let Ok(value) = crate::providers::parse_json_value_checking_tool_dups(&sse.data) else {
            return Ok(());
        };
        let Some(output) = value.pointer("/response/output").and_then(Value::as_array) else {
            return Ok(());
        };
        for (index, item) in output.iter().enumerate() {
            // An index whose item was already finalized (built-in or function/
            // custom tool finalized at `output_item.done`) is written from its
            // outcome in `normalize_responses_terminal_frame`; its terminal item
            // is never evaluated again and never delivered unverified (N1, Bug 13).
            if self.responses_builtin_outcomes.contains_key(&index)
                || self.responses_finalized_indexes.contains(&index)
            {
                continue;
            }
            let chunk = match crate::builtin_items::classify_responses_item(item) {
                // A built-in terminal item always supersedes what was streamed
                // at its index and is the evaluation input (B1.3); a different
                // item there is an identity conflict (`buffer_tool_chunk`).
                crate::builtin_items::Classification::Builtin(kind) => {
                    crate::stream_events::builtin_snapshot_chunk(index, item, kind)
                }
                crate::builtin_items::Classification::Legacy => {
                    let chunk = crate::stream_events::responses_snapshot_chunk(index, item);
                    if self.completed_evaluations.iter().any(|evaluation| {
                        let call = &evaluation.tool_call;
                        call.index == Some(index)
                            && Some(call.call_id.as_str()) == chunk.update.call_id.as_deref()
                            && Some(call.name.as_str()) == chunk.update.name.as_deref()
                            && Some(&call.arguments) == chunk.update.initial_arguments.as_ref()
                    }) {
                        continue;
                    }
                    chunk
                }
                _ => continue,
            };
            let _ = self.buffer_tool_chunk(chunk, sequence)?;
        }
        Ok(())
    }

    pub(super) fn normalize_responses_terminal_frame(&mut self, raw_event: &[u8]) -> Vec<u8> {
        let Some(sse) = parse_sse(raw_event) else {
            return raw_event.to_vec();
        };
        if sse.data.trim() == "[DONE]" {
            return raw_event.to_vec();
        }
        let mut value = match crate::providers::parse_json_value_checking_tool_dups(&sse.data) {
            Ok(value) => value,
            Err(error) => {
                return self.terminate_for_protocol_error(
                    "duplicate_json_key_terminal",
                    format!("upstream Responses terminal frame failed strict JSON check: {error}"),
                );
            }
        };
        let event_type = value.get("type").and_then(Value::as_str);
        if is_one_complete_sse_event(raw_event)
            && matches!(
                event_type,
                Some(
                    "response.completed"
                        | "response.done"
                        | "response.incomplete"
                        | "response.failed"
                )
            )
        {
            self.responses_terminal_emitted = true;
        }
        let successful_terminal = is_one_complete_sse_event(raw_event)
            && !self.terminal_error_finalizing
            && matches!(event_type, Some("response.completed" | "response.done"))
            && value.pointer("/response/status").and_then(Value::as_str) == Some("completed");
        let Some(response) = value.get_mut("response") else {
            return raw_event.to_vec();
        };
        let original = response.clone();
        if let Some(items) = response.get("output").and_then(Value::as_array) {
            let mut output = Vec::new();
            for (index, item) in items.iter().enumerate() {
                // Streaming `post_tool_result` redaction/block (Bug 14).
                if let Some(transformed) = self.responses_post_tool_items.get(&index) {
                    output.push(transformed.clone());
                    continue;
                }
                // Routed by index, not by the terminal item's type (N1).
                if let Some(written) = self.builtin_terminal_item(index, item) {
                    output.push(written);
                    continue;
                }
                let evaluation = self
                    .completed_evaluations
                    .iter()
                    .rev()
                    .find(|evaluation| evaluation.tool_call.index == Some(index));
                let Some(evaluation) = evaluation.filter(|_| {
                    matches!(
                        item.get("type").and_then(Value::as_str),
                        Some("function_call") | Some("custom_tool_call")
                    )
                }) else {
                    output.push(item.clone());
                    continue;
                };
                // Match this exact output position. A malformed peer may reuse
                // a native call ID across siblings.
                let mut call = evaluation.tool_call.clone();
                call.index = Some(0);
                let key = (index, call.call_id.clone());
                let canonical_allowed_body = || {
                    if let Some(delivered) = self.responses_allowed_items.get(&key) {
                        if terminal_legacy_item_matches_delivered(
                            item,
                            delivered,
                            &evaluation.tool_call,
                        ) {
                            // Preserve upstream item envelope fields (such as optional
                            // `status` absence) while enforcing canonical JSON arguments.
                            let mut normalized = item.clone();
                            if item.get("type").and_then(Value::as_str) == Some("function_call")
                                && !crate::providers::is_malformed_arguments_envelope(
                                    &evaluation.tool_call.arguments,
                                )
                                && let Some(obj) = normalized.as_object_mut()
                            {
                                let canonical_str =
                                    serde_json::to_string(&evaluation.tool_call.arguments)
                                        .unwrap_or_else(|_| "{}".to_string());
                                obj.insert("arguments".into(), Value::String(canonical_str));
                            }
                            return json!({"output":[normalized]});
                        }
                        // Terminal snapshot tampered with an already-finalized
                        // tool call: replace with a removal notice (Bug 2 / 13).
                        let item_type = item
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("function_call");
                        let notice_item = Self::responses_message_lifecycle(
                            index,
                            &format!("msg_mw_removed_{index}"),
                            &crate::builtin_items::removal_notice(item_type),
                        )
                        .1;
                        return json!({"output":[notice_item]});
                    }
                    json!({"output":[item]})
                };
                let approved = self.responses_approved_calls.contains(&key);
                // A call evaluated through several views follows its combined
                // verdict (S2), never the last view's.
                let final_action = self
                    .responses_item_actions
                    .get(&key)
                    .unwrap_or(&evaluation.final_action);
                let safe = match final_action {
                    FinalAction::Ask if approved => canonical_allowed_body(),
                    FinalAction::Deny(_) | FinalAction::Ask => {
                        if let Some(item) = self.responses_disarmed_calls.get(&key) {
                            json!({"output":[item]})
                        } else {
                            let body = json!({"output":[item]});
                            let explanation = match final_action {
                                FinalAction::Deny(reason) => {
                                    format!("[ModelWarden] blocked: {reason}")
                                }
                                _ => ASK_BLOCK_REASON.to_owned(),
                            };
                            crate::block::remove_blocked_tool_call(
                                body,
                                ProviderFormat::OpenAIResponses,
                                &call,
                                &explanation,
                            )
                        }
                    }
                    _ => canonical_allowed_body(),
                };
                if let Some(items) = safe.get("output").and_then(Value::as_array) {
                    output.extend(items.iter().cloned());
                }
            }
            // Inline notices were streamed as complete items at fresh
            // positions; list them where the client saw them.
            for (index, item) in &self.responses_inline_notices {
                output.insert((*index).min(output.len()), item.clone());
            }
            response["output"] = Value::Array(output);
        }
        let mut notice_events = Vec::new();
        if successful_terminal
            && let Some(output) = response.get_mut("output").and_then(Value::as_array_mut)
            && self
                .responses_observed_output_high_water
                .is_some_and(|high_water| output.len() >= high_water.max(self.next_free_index))
        {
            // No speculative high index and no rewriting of upstream tool
            // positions: this message is the next actual terminal output.
            // A malformed snapshot shorter than an observed public position
            // cannot establish a collision-free place for the notice.
            if self.responses_judge_unavailable_pending && output.len() >= self.next_free_index {
                let index = output.len();
                let mut item_id = format!("msg_mw_notice_{}", uuid::Uuid::new_v4());
                while output
                    .iter()
                    .any(|item| item.get("id").and_then(Value::as_str) == Some(item_id.as_str()))
                {
                    // At most output.len() collisions: every suffix is
                    // distinct, and the upstream output is already bounded.
                    item_id.push('_');
                }
                let (events, item) = self.responses_message_lifecycle_sequenced(
                    index,
                    &item_id,
                    JUDGE_UNAVAILABLE_TEXT,
                );
                self.responses_judge_unavailable_notice = Some((index, item));
                self.responses_judge_unavailable_pending = false;
                notice_events = events;
            }
            if let Some((index, item)) = self.responses_judge_unavailable_notice.as_ref()
                && output.len() == *index
            {
                output.push(item.clone());
            }
            if output.len() >= self.next_free_index
                && let Some(text) = self.responses_admission_notice_pending.take()
            {
                let index = output.len();
                let mut item_id = format!("msg_mw_notice_{}", uuid::Uuid::new_v4());
                while output
                    .iter()
                    .any(|item| item.get("id").and_then(Value::as_str) == Some(item_id.as_str()))
                {
                    item_id.push('_');
                }
                let (events, item) =
                    self.responses_message_lifecycle_sequenced(index, &item_id, &text);
                self.responses_admission_notice = Some((index, item));
                notice_events.extend(events);
            }
            if let Some((index, item)) = self.responses_admission_notice.as_ref()
                && output.len() == *index
            {
                output.push(item.clone());
            }
        }
        let original_had_malformed =
            crate::providers::find_malformed_arguments_error(&original).is_some();
        let has_client_executed_output = response
            .get("output")
            .and_then(Value::as_array)
            .is_some_and(|items| {
                items
                    .iter()
                    .any(crate::builtin_items::is_client_executed_item)
            });
        if original_had_malformed
            && crate::providers::find_malformed_arguments_error(response).is_some()
        {
            return self.terminate_for_protocol_error(
                "duplicate_json_key_terminal",
                "upstream Responses terminal frame carried un-normalized duplicate/malformed tool arguments",
            );
        }
        let response_changed = *response != original;
        if !response_changed && !original_had_malformed && !has_client_executed_output {
            return raw_event.to_vec();
        }
        if let Some(seq) = value.get("sequence_number").and_then(Value::as_u64) {
            if response_changed || seq < self.responses_next_sequence_number {
                value["sequence_number"] = json!(self.next_responses_sequence());
            } else {
                self.observe_responses_sequence(seq);
            }
        }
        let line_ending = if raw_event.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        // Preserve event/id/retry/comment fields; replace only the JSON data. Every
        // SSE line end counts: read with `str::lines`, a lone-CR event was one
        // `event:` line that carried the raw `data:` with it (Reviewer, Batch A).
        let mut output = String::new();
        for line in crate::stream_sse::sse_lines(&String::from_utf8_lossy(raw_event)) {
            if !line.is_empty() && !line.starts_with("data:") {
                output.push_str(line);
                output.push_str(line_ending);
            }
        }
        output.push_str("data: ");
        output.push_str(&value.to_string());
        output.push_str(line_ending);
        output.push_str(line_ending);
        notice_events.extend_from_slice(output.as_bytes());
        notice_events
    }

    /// A mid-stream notice as a complete assistant message at the next output
    /// position after everything seen so far, including a withheld held call.
    /// Without a representable position no notice is placed. An upstream item
    /// streamed later at the same position keeps its own events; the terminal
    /// snapshot then lists the notice first and that item after it.
    pub(super) fn responses_inline_notice(&mut self, text: &str) -> Vec<u8> {
        let Some(high_water) = self.responses_observed_output_high_water else {
            return Vec::new();
        };
        let index = high_water.max(self.next_free_index);
        let mut item_id = format!("msg_mw_notice_{}", uuid::Uuid::new_v4());
        while self
            .responses_inline_notices
            .iter()
            .any(|(_, item)| item.get("id").and_then(Value::as_str) == Some(item_id.as_str()))
        {
            item_id.push('_');
        }
        let (events, item) = self.responses_message_lifecycle_sequenced(index, &item_id, text);
        self.responses_observed_output_high_water = Some(index + 1);
        self.next_free_index = self.next_free_index.max(index + 1);
        self.responses_inline_notices.push((index, item));
        events
    }

    /// Sequenced form of [`Self::responses_message_lifecycle`] that stamps a
    /// strictly monotonic `sequence_number` on every synthesized Responses SSE
    /// event (Bug 13).
    pub(super) fn responses_message_lifecycle_sequenced(
        &mut self,
        index: usize,
        item_id: &str,
        text: &str,
    ) -> (Vec<u8>, Value) {
        let part = json!({"type":"output_text","text":text,"annotations":[]});
        let item = json!({
            "id":item_id,"type":"message","role":"assistant",
            "status":"completed","content":[part]
        });
        let mut output = Vec::new();
        for (event, data) in [
            (
                "response.output_item.added",
                json!({"output_index":index,"item":{
                    "id":item_id,"type":"message","role":"assistant",
                    "status":"in_progress","content":[]
                }}),
            ),
            (
                "response.content_part.added",
                json!({"output_index":index,"item_id":item_id,"content_index":0,
                    "part":{"type":"output_text","text":"","annotations":[]}}),
            ),
            (
                "response.output_text.delta",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"delta":text}),
            ),
            (
                "response.output_text.done",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"text":text}),
            ),
            (
                "response.content_part.done",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"part":part}),
            ),
            (
                "response.output_item.done",
                json!({"output_index":index,"item":item}),
            ),
        ] {
            let mut data = data;
            data["type"] = json!(event);
            data["sequence_number"] = json!(self.next_responses_sequence());
            output.extend_from_slice(format!("event: {event}\ndata: {data}\n\n").as_bytes());
        }
        (output, item)
    }

    /// A completed assistant message is consumed by native Responses clients
    /// and retained in the next request's history. An unattached delta is not.
    pub(super) fn responses_message_lifecycle(
        index: usize,
        item_id: &str,
        text: &str,
    ) -> (Vec<u8>, Value) {
        let part = json!({"type":"output_text","text":text,"annotations":[]});
        let item = json!({
            "id":item_id,"type":"message","role":"assistant",
            "status":"completed","content":[part]
        });
        let mut output = Vec::new();
        for (event, data) in [
            (
                "response.output_item.added",
                json!({"output_index":index,"item":{
                    "id":item_id,"type":"message","role":"assistant",
                    "status":"in_progress","content":[]
                }}),
            ),
            (
                "response.content_part.added",
                json!({"output_index":index,"item_id":item_id,"content_index":0,
                    "part":{"type":"output_text","text":"","annotations":[]}}),
            ),
            (
                "response.output_text.delta",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"delta":text}),
            ),
            (
                "response.output_text.done",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"text":text}),
            ),
            (
                "response.content_part.done",
                json!({"output_index":index,"item_id":item_id,"content_index":0,"part":part}),
            ),
            (
                "response.output_item.done",
                json!({"output_index":index,"item":item}),
            ),
        ] {
            let mut data = data;
            data["type"] = json!(event);
            output.extend_from_slice(format!("event: {event}\ndata: {data}\n\n").as_bytes());
        }
        (output, item)
    }
}

/// Verify that a terminal snapshot `function_call` / `custom_tool_call` item
/// matches the already-finalized canonical item (so a tampered terminal
/// snapshot cannot smuggle altered arguments or tool names).
fn terminal_legacy_item_matches_delivered(
    terminal_item: &Value,
    delivered: &Value,
    evaluated_call: &ToolCall,
) -> bool {
    let t_type = terminal_item.get("type").and_then(Value::as_str);
    let d_type = delivered.get("type").and_then(Value::as_str);
    if t_type != d_type {
        return false;
    }
    if terminal_item.get("name").and_then(Value::as_str)
        != delivered.get("name").and_then(Value::as_str)
    {
        return false;
    }
    let t_call_id = terminal_item
        .get("call_id")
        .or_else(|| terminal_item.get("id"))
        .and_then(Value::as_str);
    if let Some(cid) = t_call_id
        && cid != evaluated_call.call_id
    {
        return false;
    }
    if t_type == Some("custom_tool_call") {
        let t_input = terminal_item
            .get("input")
            .and_then(Value::as_str)
            .unwrap_or("");
        let d_input = delivered.get("input").and_then(Value::as_str).unwrap_or("");
        return t_input == d_input;
    }
    let t_args = crate::providers::arguments_from_value(terminal_item.get("arguments"));
    !crate::providers::is_malformed_arguments_envelope(&t_args)
        && t_args == evaluated_call.arguments
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured() -> (StreamPipeline, ModelWardenConfig) {
        let mut config = ModelWardenConfig::default_valid();
        config.heuristics_only = true;
        config.loop_prevention.enabled = true;
        config.loop_prevention.behavioral.enabled = true;
        config.loop_prevention.behavioral.max_tool_calls = 1;
        config.loop_prevention.behavioral.max_category_calls = 100;
        let pipeline = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "terminal".into(),
            uuid::Uuid::nil().to_string(),
            100,
        )
        .with_safety_config(&config)
        .with_behavioral_detector(mw_core::behavioral::BehavioralDetector::from_config(
            &config.loop_prevention.behavioral,
        ));
        (pipeline, config)
    }

    fn snapshot(kind: &str, count: usize) -> Value {
        let output = (0..count).map(|index| json!({"type":"function_call","id":"same-item-id","call_id":"same-call-id","name":"write_file","arguments":json!({"path":format!("/tmp/terminal-{index}")}).to_string()})).collect::<Vec<_>>();
        json!({"type":kind,"response":{"id":"response","status":if kind=="response.incomplete" {"incomplete"} else {"completed"},"vendor":"retained","output":output}})
    }

    fn frame(value: &Value) -> Vec<u8> {
        format!(
            "id: 17\r\nretry: 1500\r\nevent: {}\r\ndata: {value}\r\n\r\n",
            value["type"].as_str().unwrap()
        )
        .into_bytes()
    }

    fn terminal_value(output: &mut Vec<u8>) -> Value {
        let frames = crate::stream_sse::drain_complete_sse_events(output);
        serde_json::from_str(&parse_sse(frames.last().unwrap()).unwrap().data).unwrap()
    }

    #[tokio::test]
    async fn responses_terminal_calls_preserve_siblings_metadata_and_policy() {
        for kind in ["response.completed", "response.done", "response.incomplete"] {
            let (mut pipeline, config) = configured();
            let mut output = pipeline
                .process_chunk(&frame(&snapshot(kind, 3)), &config)
                .await;
            let text = String::from_utf8_lossy(&output);
            assert!(text.contains("id: 17\r\nretry: 1500"));
            assert!(text.contains("/tmp/terminal-0"));
            assert!(!text.contains("/tmp/terminal-1"));
            assert!(!text.contains("/tmp/terminal-2"));
            assert_eq!(pipeline.completed_evaluations.len(), 3);
            assert_eq!(
                pipeline.completed_evaluations[0].final_action,
                FinalAction::Allow
            );
            let terminal = terminal_value(&mut output);
            assert_eq!(terminal["response"]["vendor"], "retained");
            assert_eq!(terminal["response"]["output"].as_array().unwrap().len(), 3);
            assert!(
                terminal["response"]["output"][0]["arguments"]
                    .as_str()
                    .unwrap()
                    .contains("/tmp/terminal-0")
            );
            assert!(
                terminal["response"]["output"][1]["arguments"]
                    .as_str()
                    .unwrap()
                    .contains("behavioral:tool_frequency")
            );
            for index in 1..3 {
                let recorded = pipeline
                    .responses_disarmed_calls
                    .get(&(index, "same-call-id".to_string()))
                    .expect("disarmed call recorded");
                assert_eq!(&terminal["response"]["output"][index], recorded);
                assert_eq!(recorded["id"], format!("fc_mw_disarmed_{index}"));
                assert_eq!(recorded["call_id"], "same-call-id");
                assert_eq!(recorded["status"], "completed");
            }
        }
    }

    #[tokio::test]
    async fn responses_terminal_snapshot_replaces_conflicting_withheld_arguments() {
        let (mut pipeline, config) = configured();
        let added = json!({"type":"response.output_item.added","output_index":0,"item":{"type":"function_call","call_id":"same-call-id","name":"write_file","arguments":""}});
        let delta = json!({"type":"response.function_call_arguments.delta","output_index":0,"delta":"{\"path\":\"/tmp/stale-fragment\"}"});
        assert!(
            pipeline
                .process_chunk(&frame(&added), &config)
                .await
                .is_empty()
        );
        assert!(
            pipeline
                .process_chunk(&frame(&delta), &config)
                .await
                .is_empty()
        );
        let mut output = pipeline
            .process_chunk(&frame(&snapshot("response.completed", 1)), &config)
            .await;
        assert!(!String::from_utf8_lossy(&output).contains("stale-fragment"));
        assert_eq!(pipeline.completed_evaluations.len(), 1);
        assert_eq!(
            pipeline.completed_evaluations[0].tool_call.arguments,
            json!({"path":"/tmp/terminal-0"})
        );
        assert_eq!(
            terminal_value(&mut output),
            snapshot("response.completed", 1)
        );
    }

    #[tokio::test]
    async fn responses_terminal_reconstruction_obeys_pending_tool_budget() {
        let (mut pipeline, config) = configured();
        pipeline.streaming_config.max_pending_tool_calls = 1;
        let output = pipeline
            .process_chunk(&frame(&snapshot("response.completed", 2)), &config)
            .await;
        assert!(pipeline.is_terminated_for_limit());
        assert!(output.is_empty());
        assert!(pipeline.pending.is_empty());
        assert_eq!(pipeline.total_pending_raw_bytes, 0);
    }

    #[tokio::test]
    async fn responses_terminal_audit_only_keeps_original_calls() {
        let (mut pipeline, mut config) = configured();
        config.audit_only = true;
        let original = snapshot("response.completed", 2);
        let mut output = pipeline.process_chunk(&frame(&original), &config).await;
        assert_eq!(terminal_value(&mut output), original);
        assert_eq!(pipeline.completed_evaluations.len(), 2);
        assert!(
            pipeline
                .completed_evaluations
                .iter()
                .all(|evaluation| evaluation.final_action == FinalAction::Allow)
        );
    }

    #[tokio::test]
    async fn disabling_stream_clears_recorded_responses_decisions() {
        let (mut pipeline, mut config) = configured();
        let _ = pipeline.emit_disarmed_tool_delta(
            3,
            Some("call-stale"),
            "read_file",
            "stale reason",
            false,
        );
        pipeline
            .responses_approved_calls
            .insert((4, "call-approved-stale".into()));
        assert_eq!(pipeline.responses_disarmed_calls.len(), 1);
        assert_eq!(pipeline.responses_approved_calls.len(), 1);

        config.enabled = false;
        let frame = b"data: disabled passthrough\n\n";
        assert_eq!(pipeline.process_chunk(frame, &config).await, frame);
        assert!(pipeline.responses_disarmed_calls.is_empty());
        assert!(pipeline.responses_approved_calls.is_empty());
    }

    async fn unavailable_pipeline() -> (
        StreamPipeline,
        ModelWardenConfig,
        Arc<Mutex<ErrorStore>>,
        Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use axum::{Json, Router, http::StatusCode, routing::post};
        let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = attempts.clone();
        let app = Router::new().route(
            "/v1/chat/completions",
            post(move || {
                let observed = observed.clone();
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({"error":{"message":"inert loopback judge unavailable"}})),
                    )
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!(
            "http://{}/v1/chat/completions",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut value = serde_json::to_value(ModelWardenConfig::default_valid()).unwrap();
        value["enabled"] = json!(true);
        value["heuristics_only"] = json!(false);
        value["on_error"] = json!("allow");
        // This control exercises notice delivery and Judge errors only; it
        // must not initialize an ambient audit baseline or replay files.
        value["audit"]["enabled"] = json!(false);
        value["audit"]["persist_enabled"] = json!(false);
        value["session_replay"]["persist_enabled"] = json!(false);
        value["judge"]["review_policy"] = json!("all_tools");
        value["judge"]["smart_mode"] = json!(false);
        value["judge"]["provider_chain"] = json!([{
            "name":"native-notice-test","model":"inert-judge",
            "endpoint":endpoint,"api_key":"inert-loopback-key"
        }]);
        value["judge"]["max_retries"] = json!(0);
        value["judge"]["timeout_ms"] = json!(5000);
        let config: ModelWardenConfig = serde_json::from_value(value).unwrap();
        let errors = Arc::new(Mutex::new(ErrorStore::new()));
        let pipeline = StreamPipeline::new(
            ProviderFormat::OpenAIResponses,
            "native-notice-test".into(),
            uuid::Uuid::new_v4().to_string(),
            100,
        )
        .with_safety_config(&config)
        .with_error_store(Some(errors.clone()));
        (pipeline, config, errors, attempts, server)
    }

    fn notice_test_tool(index: usize) -> (Value, Vec<Vec<u8>>) {
        let id = format!("fc-inert-{index}");
        let arguments = json!({"cmd":"/usr/bin/printf inert","login":false}).to_string();
        let item = json!({"id":id,"type":"function_call","status":"completed",
            "call_id":format!("call-inert-{index}"),"name":"exec_command","arguments":arguments});
        let mut added = item.clone();
        added["status"] = json!("in_progress");
        added["arguments"] = json!("");
        let frames = vec![
            frame(&json!({"type":"response.output_item.added","output_index":index,"item":added})),
            frame(
                &json!({"type":"response.function_call_arguments.delta","output_index":index,
                "item_id":id,"delta":arguments}),
            ),
            frame(
                &json!({"type":"response.function_call_arguments.done","output_index":index,
                "item_id":id,"arguments":arguments}),
            ),
            frame(&json!({"type":"response.output_item.done","output_index":index,"item":item})),
        ];
        (item, frames)
    }

    fn notice_frames(output: &mut Vec<u8>) -> Vec<Value> {
        crate::stream_sse::drain_complete_sse_events(output)
            .iter()
            .map(|raw| serde_json::from_str(&parse_sse(raw).unwrap().data).unwrap())
            .collect()
    }

    #[tokio::test]
    async fn responses_fail_open_notice_complete_lifecycle_preserves_text_and_multiple_tools() {
        let (mut pipeline, config, errors, attempts, server) = unavailable_pipeline().await;
        let (text_events, text_item) =
            StreamPipeline::responses_message_lifecycle(0, "msg-before", "preceding text");
        assert_eq!(
            pipeline.process_chunk(&text_events, &config).await,
            text_events
        );
        let mut original_items = vec![text_item];
        for index in 1..=2 {
            let (item, frames) = notice_test_tool(index);
            let mut actual = Vec::new();
            for raw in frames {
                actual.extend(pipeline.process_chunk(&raw, &config).await);
            }
            // Bug 13: Responses items now finalize immediately on `output_item.done`
            // so items remain in wire order and carry canonical arguments.
            assert!(
                String::from_utf8_lossy(&actual).contains("response.output_item.done"),
                "expected immediate finalization on output_item.done"
            );
            original_items.push(item);
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(pipeline.completed_evaluations.len(), 2);
        let original = json!({"type":"response.completed","response":{
            "id":"resp-notice","status":"completed","vendor":"preserved",
            "output":original_items}});
        let mut output = pipeline.process_chunk(&frame(&original), &config).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(pipeline.completed_evaluations.len(), 2);
        assert!(pipeline.completed_evaluations.iter().all(|evaluation| {
            evaluation.judge_verdict.is_none() && evaluation.final_action == FinalAction::Allow
        }));
        let events = notice_frames(&mut output);
        assert_eq!(events.len(), 7);
        let kinds = events
            .iter()
            .map(|event| event["type"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            kinds,
            vec![
                "response.output_item.added",
                "response.content_part.added",
                "response.output_text.delta",
                "response.output_text.done",
                "response.content_part.done",
                "response.output_item.done",
                "response.completed"
            ]
        );
        for event in &events[..6] {
            assert_eq!(event["output_index"], 3);
        }
        let notice = &events[5]["item"];
        let id = notice["id"].as_str().unwrap();
        assert!(id.starts_with("msg_mw_notice_"));
        assert_eq!(notice["type"], "message");
        assert_eq!(notice["role"], "assistant");
        assert_eq!(notice["status"], "completed");
        assert_eq!(
            notice["content"],
            json!([{
                "type":"output_text","text":"[Judge unavailable]","annotations":[]
            }])
        );
        assert_eq!(events[0]["item"]["id"], id);
        for event in &events[1..5] {
            assert_eq!(event["item_id"], id);
            assert_eq!(event["content_index"], 0);
        }
        assert_eq!(events[2]["delta"], "[Judge unavailable]");
        assert_eq!(events[3]["text"], "[Judge unavailable]");
        let terminal_items = events[6]["response"]["output"].as_array().unwrap();
        assert_eq!(&terminal_items[..3], original_items.as_slice());
        assert_eq!(terminal_items[3], *notice);
        assert_eq!(events[6]["response"]["vendor"], "preserved");
        assert!(!original_items.iter().any(|item| item["id"] == notice["id"]));
        // Repeated terminal snapshots keep the same item without another
        // lifecycle/banner; every real call still has its own error pair.
        let mut repeated = pipeline.normalize_responses_terminal_frame(&frame(&original));
        let repeated_events = notice_frames(&mut repeated);
        assert_eq!(repeated_events.len(), 1);
        assert_eq!(repeated_events[0], events[6]);
        let store = errors.lock().unwrap();
        let reports = store.all(0, 16);
        // Item 11: the two calls' identical pairs are counted on one entry
        // each, so the captures are summed: two per call, none for the
        // repeated snapshot.
        let captures = |severity: Option<ErrorSeverity>| -> u64 {
            reports
                .iter()
                .filter(|report| severity.is_none_or(|severity| report.severity == severity))
                .map(|report| report.occurrence_count())
                .sum()
        };
        assert_eq!(
            captures(None),
            4,
            "synthetic report kinds: {:?}",
            reports
                .iter()
                .map(|report| (
                    &report.category,
                    &report.severity,
                    &report.fingerprint,
                    report.occurrence_count()
                ))
                .collect::<Vec<_>>()
        );
        assert!(
            reports
                .iter()
                .all(|report| report.category == ErrorCategory::JudgeFailure)
        );
        assert_eq!(captures(Some(ErrorSeverity::Warning)), 2);
        assert_eq!(captures(Some(ErrorSeverity::Error)), 2);
        server.abort();
    }

    #[tokio::test]
    async fn responses_fail_open_sink_some_then_none_detaches_nested_and_outer_stores() {
        let (pipeline, config, errors, attempts, server) = unavailable_pipeline().await;
        let mut pipeline = pipeline.with_error_store(None);
        let (item, frames) = notice_test_tool(0);
        for raw in frames {
            let _ = pipeline.process_chunk(&raw, &config).await;
        }
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let terminal = frame(&json!({"type":"response.completed","response":{
            "id":"resp-detached-sink","status":"completed","output":[item]}}));
        let _ = pipeline.process_chunk(&terminal, &config).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(
            pipeline.completed_evaluations[0].final_action,
            FinalAction::Allow
        );
        let _ = pipeline.terminate_for_limit(BufferLimitExceeded::ArithmeticOverflow {
            counter: "inert-test",
        });
        assert!(errors.lock().unwrap().is_empty());
        server.abort();
    }

    #[tokio::test]
    async fn responses_fail_open_notice_eof_surfaces_notice_without_inventing_completion() {
        for status in [SpanStatus::Success, SpanStatus::Error] {
            let (mut pipeline, config, _, attempts, server) = unavailable_pipeline().await;
            let (_, frames) = notice_test_tool(0);
            let mut emitted = Vec::new();
            for raw in frames {
                emitted.extend(pipeline.process_chunk(&raw, &config).await);
            }
            // Finalized on `output_item.done` (#010 Bug 13); EOF surfaces
            // `[Judge unavailable]` notice (#002 Bug 7) without inventing a
            // synthetic `response.completed` snapshot.
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert!(String::from_utf8_lossy(&emitted).contains("response.output_item.done"));
            let tail = pipeline.finish_with_context(&config, None, status).await;
            let combined = format!(
                "{}{}",
                String::from_utf8_lossy(&emitted),
                String::from_utf8_lossy(&tail)
            );
            assert!(
                combined.contains(JUDGE_UNAVAILABLE_TEXT),
                "EOF fail-open must surface [Judge unavailable] notice: {combined}"
            );
            assert!(
                !combined.contains("response.completed"),
                "EOF must never invent a synthetic response.completed snapshot: {combined}"
            );
            assert!(!pipeline.responses_judge_unavailable_pending);
            assert!(pipeline.responses_judge_unavailable_notice.is_some());
            server.abort();
        }
    }

    #[tokio::test]
    async fn responses_fail_open_notice_incomplete_does_not_invent_completed_message() {
        let (mut pipeline, config, _, attempts, server) = unavailable_pipeline().await;
        let (item, frames) = notice_test_tool(0);
        let mut item_out = Vec::new();
        for raw in frames {
            item_out.extend(pipeline.process_chunk(&raw, &config).await);
        }
        assert!(String::from_utf8_lossy(&item_out).contains("response.output_item.done"));
        let incomplete = frame(&json!({"type":"response.incomplete","response":{
            "id":"resp-incomplete","status":"incomplete","output":[item],
            "incomplete_details":{"reason":"max_output_tokens"}}}));
        let output = pipeline.process_chunk(&incomplete, &config).await;
        // Honest incomplete terminal preserved without inventing a completed notice.
        assert_eq!(output, incomplete);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(pipeline.finish(&config).await.is_empty());
        assert!(!pipeline.responses_judge_unavailable_pending);
        assert!(pipeline.responses_judge_unavailable_notice.is_none());
        server.abort();
    }

    #[test]
    fn responses_notice_rejects_unknown_terminal_positions_and_status() {
        for value in [
            json!({"type":"response.completed","response":{"status":"incomplete","output":[]}}),
            json!({"type":"response.completed","response":{"status":"completed"}}),
            json!({"type":"response.completed","response":{"status":"completed","output":[]}}),
        ] {
            let (mut pipeline, _) = configured();
            pipeline.responses_judge_unavailable_pending = true;
            pipeline.next_free_index = 1;
            let raw = frame(&value);
            assert_eq!(pipeline.normalize_responses_terminal_frame(&raw), raw);
            assert!(pipeline.responses_judge_unavailable_notice.is_none());
        }
    }

    #[test]
    fn responses_notice_ids_are_distinct_across_responses_and_done_is_supported() {
        let mut ids = std::collections::HashSet::new();
        for _ in 0..2 {
            let (mut pipeline, _) = configured();
            pipeline.responses_judge_unavailable_pending = true;
            let mut output = pipeline.normalize_responses_terminal_frame(&frame(&json!({
                "type":"response.done","response":{"status":"completed","output":[]}
            })));
            let events = notice_frames(&mut output);
            assert_eq!(events.len(), 7);
            assert_eq!(events[5]["output_index"], 0);
            assert!(ids.insert(events[5]["item"]["id"].as_str().unwrap().to_owned()));
            assert_eq!(events[6]["response"]["output"][0], events[5]["item"]);
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_coexists_with_real_judge_failure_and_dedupes() {
        let (pipeline, config, errors, attempts, server) = unavailable_pipeline().await;
        let admission = format!(
            "{}\n[ModelWarden] inert DLP admission notice",
            "ModelWarden test admission notice."
        );
        let mut pipeline = pipeline.with_responses_admission_notice(Some(admission.clone()));
        let (text_events, text_item) = StreamPipeline::responses_message_lifecycle(
            0,
            "msg-upstream",
            "original assistant text",
        );
        assert_eq!(
            pipeline.process_chunk(&text_events, &config).await,
            text_events
        );
        let (tool, frames) = notice_test_tool(1);
        let mut tool_out = Vec::new();
        for raw in frames {
            tool_out.extend(pipeline.process_chunk(&raw, &config).await);
        }
        assert!(String::from_utf8_lossy(&tool_out).contains("response.output_item.done"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        let original_items = vec![text_item, tool.clone()];
        let terminal = json!({"type":"response.completed","response":{
            "id":"resp-both-notices","status":"completed","output":original_items,
            "vendor":"unchanged"
        }});
        let mut output = pipeline.process_chunk(&frame(&terminal), &config).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(pipeline.completed_evaluations.len(), 1);
        assert!(pipeline.completed_evaluations[0].judge_verdict.is_none());
        assert_eq!(
            pipeline.completed_evaluations[0].final_action,
            FinalAction::Allow
        );
        let events = notice_frames(&mut output);
        assert!(output.is_empty());
        assert_eq!(events.len(), 13);
        let kinds = [
            "response.output_item.added",
            "response.content_part.added",
            "response.output_text.delta",
            "response.output_text.done",
            "response.content_part.done",
            "response.output_item.done",
        ];
        let terminal_items = events[12]["response"]["output"].as_array().unwrap();
        assert_eq!(&terminal_items[..2], original_items.as_slice());
        let mut ids = std::collections::HashSet::new();
        for (offset, index, text) in [
            (0usize, 2usize, JUDGE_UNAVAILABLE_TEXT),
            (6, 3, admission.as_str()),
        ] {
            let notice = &events[offset + 5]["item"];
            let id = notice["id"].as_str().unwrap();
            assert!(ids.insert(id));
            assert!(!original_items.iter().any(|item| item["id"] == id));
            assert_eq!(notice["status"], "completed");
            assert_eq!(notice["role"], "assistant");
            assert_eq!(
                notice["content"],
                json!([{
                    "type":"output_text","text":text,"annotations":[]
                }])
            );
            for (event, kind) in events[offset..offset + 6].iter().zip(kinds) {
                assert_eq!(event["type"], kind);
                assert_eq!(event["output_index"], index);
            }
            assert_eq!(events[offset]["item"]["id"], id);
            assert_eq!(events[offset]["item"]["status"], "in_progress");
            assert_eq!(events[offset]["item"]["content"], json!([]));
            for event in &events[offset + 1..offset + 5] {
                assert_eq!(event["item_id"], id);
                assert_eq!(event["content_index"], 0);
            }
            assert_eq!(events[offset + 1]["part"]["text"], "");
            assert_eq!(events[offset + 2]["delta"], text);
            assert_eq!(events[offset + 3]["text"], text);
            assert_eq!(events[offset + 4]["part"], notice["content"][0]);
            assert_eq!(terminal_items[index], *notice);
        }
        assert_eq!(events[12]["type"], "response.completed");
        assert_eq!(events[12]["response"]["vendor"], "unchanged");
        assert!(pipeline.responses_admission_notice_pending.is_none());
        for value in [&terminal, &events[12]] {
            let mut repeated = pipeline.normalize_responses_terminal_frame(&frame(value));
            assert_eq!(notice_frames(&mut repeated), vec![events[12].clone()]);
            assert!(repeated.is_empty());
        }
        {
            let store = errors.lock().unwrap();
            let reports = store.all(0, 8);
            assert_eq!(reports.len(), 2);
            assert!(
                reports
                    .iter()
                    .all(|report| report.category == ErrorCategory::JudgeFailure)
            );
            assert_eq!(
                reports
                    .iter()
                    .filter(|report| report.severity == ErrorSeverity::Warning)
                    .count(),
                1
            );
            assert_eq!(
                reports
                    .iter()
                    .filter(|report| report.severity == ErrorSeverity::Error)
                    .count(),
                1
            );
        }
        server.abort();
        let _ = server.await;
    }

    #[tokio::test]
    async fn responses_admission_notice_eof_and_cancellation_do_not_invent_completion() {
        for status in [SpanStatus::Success, SpanStatus::Skipped, SpanStatus::Error] {
            let (pipeline, config) = configured();
            let mut pipeline = pipeline
                .with_responses_admission_notice(Some("ModelWarden test admission notice.".into()));
            let created = frame(&json!({"type":"response.created","response":{
                "id":"resp-no-terminal","status":"in_progress","output":[]
            }}));
            assert_eq!(pipeline.process_chunk(&created, &config).await, created);
            assert!(
                pipeline
                    .finish_with_context(&config, None, status)
                    .await
                    .is_empty()
            );
            assert!(pipeline.responses_admission_notice_pending.is_none());
            assert!(pipeline.responses_admission_notice.is_none());
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_failed_incomplete_and_malformed_terminals_stay_honest() {
        for value in [
            json!({"type":"response.failed","response":{"id":"resp-failed",
                "status":"failed","output":[],"error":{"code":"inert","message":"inert failure"}}}),
            json!({"type":"response.incomplete","response":{"id":"resp-incomplete",
                "status":"incomplete","output":[],"incomplete_details":{"reason":"max_output_tokens"}}}),
            json!({"type":"response.completed","response":{"status":"incomplete","output":[]}}),
            json!({"type":"response.completed","response":{"status":"completed"}}),
        ] {
            let (pipeline, config) = configured();
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            let raw = frame(&value);
            assert_eq!(pipeline.process_chunk(&raw, &config).await, raw);
            assert!(pipeline.finish(&config).await.is_empty());
            assert!(pipeline.responses_admission_notice_pending.is_none());
            assert!(pipeline.responses_admission_notice.is_none());
        }
    }

    /// Reviewer (Batch A): a frame already cut out is closed input, so every blank-line
    /// form ends it, a final CR included. A failed terminal still marks the stream
    /// failed, and a successful one still places the admission notice, whether the
    /// framer cut it mid-stream or it is the stream's tail at its end.
    #[tokio::test]
    async fn every_blank_line_form_ends_a_terminal_frame_already_cut_out() {
        let blanks = [
            "\n\n", "\n\r\n", "\n\r", "\r\n\n", "\r\n\r\n", "\r\n\r", "\r\r\n", "\r\r",
        ];
        let failed = json!({"type":"response.failed","response":{"id":"resp-failed",
            "status":"failed","output":[],"error":{"code":"server_error","message":"failed"}}});
        let completed = json!({"type":"response.completed","response":{
            "status":"completed","output":[]}});
        let mut wrong = Vec::new();
        for blank in blanks {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            let written = |value: &Value| {
                format!(
                    "event: {}{line_end}data: {value}{blank}",
                    value["type"].as_str().unwrap()
                )
            };
            for mid_stream in [true, false] {
                let more = if mid_stream { ": keep-alive\n\n" } else { "" };
                let (mut pipeline, config) = configured();
                let input = format!("{}{more}", written(&failed));
                pipeline.process_chunk(input.as_bytes(), &config).await;
                pipeline.finish(&config).await;
                if !matches!(
                    pipeline.token_usage.terminal_disposition(),
                    Some(NativeStreamDisposition::Failed(_))
                ) {
                    wrong.push(format!(
                        "failed {blank:?} mid-stream={mid_stream}: not failed"
                    ));
                }
                let (pipeline, config) = configured();
                let mut pipeline =
                    pipeline.with_responses_admission_notice(Some("admission notice".into()));
                let input = format!("{}{more}", written(&completed));
                let mut output = pipeline.process_chunk(input.as_bytes(), &config).await;
                output.extend(pipeline.finish(&config).await);
                if !String::from_utf8_lossy(&output).contains("admission notice") {
                    wrong.push(format!(
                        "completed {blank:?} mid-stream={mid_stream}: no notice"
                    ));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// Batch A (review #26709): the pipeline's token usage (counters, disposition,
    /// validity, every field) is the one the same stream written with LF lines
    /// gives, whatever blank-line form ends its events, whole or a byte at a time.
    #[tokio::test]
    async fn every_blank_line_form_gives_the_pipeline_the_lf_token_usage() {
        let blanks = [
            "\n\n", "\n\r\n", "\n\r", "\r\n\n", "\r\n\r\n", "\r\n\r", "\r\r\n", "\r\r",
        ];
        let streams: [(&str, ProviderFormat, &[&str]); 6] = [
            (
                "openai usage",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    r#"data: {"choices":[{"index":0,"delta":{},"finish_reason":"stop"}],"usage":{"prompt_tokens":11,"completion_tokens":7,"total_tokens":18}}"#,
                    "data: [DONE]",
                ],
            ),
            (
                "openai failure",
                ProviderFormat::OpenAI,
                &[
                    r#"data: {"choices":[{"index":0,"delta":{"content":"hi"}}]}"#,
                    "event: error\ndata: {\"error\":{\"message\":\"private\"}}",
                ],
            ),
            (
                "anthropic usage",
                ProviderFormat::Anthropic,
                &[
                    "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":1}}}",
                    "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":7}}",
                    "event: message_stop\ndata: {\"type\":\"message_stop\"}",
                ],
            ),
            (
                "anthropic failure",
                ProviderFormat::Anthropic,
                &[
                    "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"x\"}}",
                ],
            ),
            (
                "responses usage",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[],\"usage\":{\"input_tokens\":11,\"output_tokens\":7,\"total_tokens\":18}}}",
                ],
            ),
            (
                "responses failure",
                ProviderFormat::OpenAIResponses,
                &[
                    "event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[],\"error\":{\"code\":\"server_error\",\"message\":\"x\"}}}",
                ],
            ),
        ];
        let render = |events: &[&str], blank: &str| -> Vec<u8> {
            let line_end = if blank.starts_with("\r\n") {
                "\r\n"
            } else {
                &blank[..1]
            };
            events
                .iter()
                .map(|event| format!("{}{blank}", event.replace('\n', line_end)))
                .collect::<String>()
                .into_bytes()
        };
        let usage = |format: ProviderFormat, chunks: Vec<Vec<u8>>| async move {
            let (_, config) = configured();
            let mut pipeline = StreamPipeline::new(
                format,
                "usage-parity".to_string(),
                uuid::Uuid::nil().to_string(),
                100,
            )
            .with_safety_config(&config);
            for chunk in &chunks {
                pipeline.process_chunk(chunk, &config).await;
            }
            pipeline.finish(&config).await;
            // The span status the finish leaves is the classification a trace shows.
            format!("{:?} {:?}", pipeline.drop_status, pipeline.token_usage)
        };
        let mut wrong = Vec::new();
        for (name, format, events) in streams {
            let baseline = usage(format.clone(), vec![render(events, "\n\n")]).await;
            assert!(
                !baseline.contains("terminal_disposition: None"),
                "{name}: the LF stream reached no terminal: {baseline}"
            );
            for blank in blanks {
                let stream = render(events, blank);
                let bytes: Vec<Vec<u8>> = stream.iter().map(|byte| vec![*byte]).collect();
                for (how, chunks) in [("whole", vec![stream.clone()]), ("bytewise", bytes)] {
                    let seen = usage(format.clone(), chunks).await;
                    if seen != baseline {
                        wrong.push(format!(
                            "{name} {blank:?} {how}\n  LF   {baseline}\n  this {seen}"
                        ));
                    }
                }
            }
        }
        assert!(
            wrong.is_empty(),
            "{} differ:\n{}",
            wrong.len(),
            wrong.join("\n")
        );
    }

    #[test]
    fn responses_admission_notice_requires_collision_free_known_output_positions() {
        let (pipeline, _) = configured();
        let mut pipeline =
            pipeline.with_responses_admission_notice(Some("admission notice".into()));
        pipeline.next_free_index = 1;
        let raw = frame(&json!({"type":"response.completed","response":{
            "status":"completed","output":[]
        }}));
        assert_eq!(pipeline.normalize_responses_terminal_frame(&raw), raw);
        assert!(pipeline.responses_admission_notice.is_none());
        assert_eq!(
            pipeline.responses_admission_notice_pending.as_deref(),
            Some("admission notice")
        );
    }

    #[test]
    fn responses_admission_notice_ids_are_unique_and_done_is_supported() {
        let mut ids = std::collections::HashSet::new();
        for _ in 0..2 {
            let (pipeline, _) = configured();
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            let existing = json!({"id":"msg_mw_notice_upstream","type":"message",
            "role":"assistant","status":"completed","content":[{
                "type":"output_text","text":"original","annotations":[]
            }]});
            let mut output = pipeline.normalize_responses_terminal_frame(&frame(&json!({
                "type":"response.done","response":{"status":"completed","output":[existing]}
            })));
            let events = notice_frames(&mut output);
            assert_eq!(events.len(), 7);
            let notice = &events[5]["item"];
            assert_ne!(notice["id"], existing["id"]);
            assert!(ids.insert(notice["id"].as_str().unwrap().to_owned()));
            assert_eq!(events[5]["output_index"], 1);
            assert_eq!(events[6]["type"], "response.done");
            assert_eq!(events[6]["response"]["output"][0], existing);
            assert_eq!(events[6]["response"]["output"][1], *notice);
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_unframed_terminal_eof_keeps_original_fragment() {
        for line_ending in ["\n", "\r\n"] {
            let (pipeline, config) = configured();
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            pipeline.responses_judge_unavailable_pending = true;
            let raw = format!(
                "event: response.completed{line_ending}data: {}{line_ending}",
                json!({"type":"response.completed","response":{
                    "id":"resp-unframed","status":"completed","output":[]
                }})
            )
            .into_bytes();
            assert!(next_complete_sse_event_bounds(&raw, 0).is_none());
            assert!(pipeline.process_chunk(&raw, &config).await.is_empty());
            // Bug 8: an unframed EOF fragment is NOT an authoritative completion
            // and must emit `response.incomplete` (`stream_truncated`), never raw
            // unframed `response.completed` or injected completion notices.
            let tail = pipeline.finish(&config).await;
            let tail_str = String::from_utf8_lossy(&tail);
            assert!(tail_str.contains("response.incomplete"), "{tail_str}");
            assert!(tail_str.contains("stream_truncated"), "{tail_str}");
            assert!(!tail_str.contains("response.completed"), "{tail_str}");
            assert!(pipeline.responses_admission_notice.is_none());
            assert!(pipeline.responses_judge_unavailable_notice.is_none());
            assert!(pipeline.responses_admission_notice_pending.is_none());
            assert!(!pipeline.responses_judge_unavailable_pending);
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_short_snapshot_cannot_reuse_observed_message_slot() {
        for message_count in [1usize, 2usize] {
            let (pipeline, config) = configured();
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            let mut original_items = Vec::new();
            for index in 0..message_count {
                let (events, item) = StreamPipeline::responses_message_lifecycle(
                    index,
                    &format!("msg-upstream-{index}"),
                    "original assistant text",
                );
                assert_eq!(pipeline.process_chunk(&events, &config).await, events);
                original_items.push(item);
            }
            // All actual slots were learned through public message events;
            // the tool-only counter remains zero in this exact reproduction.
            assert_eq!(pipeline.next_free_index, 0);
            assert_eq!(
                pipeline.responses_observed_output_high_water,
                Some(message_count)
            );
            pipeline.responses_judge_unavailable_pending = true;
            let short_output = &original_items[..message_count - 1];
            let raw = frame(&json!({"type":"response.completed","response":{
                "id":"resp-short-snapshot","status":"completed","output":short_output
            }}));
            assert_eq!(pipeline.process_chunk(&raw, &config).await, raw);
            assert!(pipeline.responses_admission_notice.is_none());
            assert!(pipeline.responses_judge_unavailable_notice.is_none());
            assert!(pipeline.finish(&config).await.is_empty());
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_invalid_or_overflowing_positions_disable_injection() {
        for index in [
            json!(u64::MAX),
            json!(-1),
            json!(null),
            json!(true),
            json!("0"),
        ] {
            let (pipeline, config) = configured();
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            let observed = frame(&json!({"type":"response.output_item.added",
                "output_index":index,"item":{"id":"msg-invalid-position","type":"message",
                    "role":"assistant","status":"in_progress","content":[]}}));
            assert_eq!(pipeline.process_chunk(&observed, &config).await, observed);
            assert!(pipeline.responses_observed_output_high_water.is_none());
            let raw = frame(&json!({"type":"response.completed","response":{
                "id":"resp-invalid-position","status":"completed","output":[]
            }}));
            assert_eq!(pipeline.process_chunk(&raw, &config).await, raw);
            assert!(pipeline.responses_admission_notice.is_none());
            assert!(pipeline.finish(&config).await.is_empty());
        }
    }

    #[tokio::test]
    async fn responses_admission_notice_disable_reenable_keeps_placement_disabled() {
        for invalid_position in [false, true] {
            let (pipeline, config, errors, attempts, server) = unavailable_pipeline().await;
            let mut pipeline =
                pipeline.with_responses_admission_notice(Some("admission notice".into()));
            if invalid_position {
                let observed = frame(&json!({"type":"response.output_item.added",
                    "output_index":"invalid","item":{"id":"msg-before-disable",
                        "type":"message","role":"assistant",
                        "status":"in_progress","content":[]}}));
                assert_eq!(pipeline.process_chunk(&observed, &config).await, observed);
                assert!(pipeline.responses_observed_output_high_water.is_none());
            } else {
                // This real public message already owns slot 1. A later
                // one-item terminal cannot establish that slot as free.
                let (observed, _) = StreamPipeline::responses_message_lifecycle(
                    1,
                    "msg-before-disable",
                    "original assistant text",
                );
                assert_eq!(pipeline.process_chunk(&observed, &config).await, observed);
                assert_eq!(pipeline.responses_observed_output_high_water, Some(2));
            }
            let mut disabled = config.clone();
            disabled.enabled = false;
            let passthrough = b": disabled passthrough\n\n";
            assert_eq!(
                pipeline.process_chunk(passthrough, &disabled).await,
                passthrough
            );
            assert!(pipeline.responses_admission_notice_pending.is_none());

            // Re-enable the same response, then use the real loopback 503
            // Judge path rather than setting the pending notice flag by hand.
            let (tool, frames) = notice_test_tool(0);
            let mut tool_out = Vec::new();
            for raw in frames {
                tool_out.extend(pipeline.process_chunk(&raw, &config).await);
            }
            assert!(String::from_utf8_lossy(&tool_out).contains("response.output_item.done"));
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            let terminal = frame(&json!({"type":"response.completed","response":{
                "id":"resp-after-reenable","status":"completed","output":[tool]}}));
            let output = pipeline.process_chunk(&terminal, &config).await;
            assert_eq!(attempts.load(Ordering::SeqCst), 1);
            assert_eq!(pipeline.completed_evaluations.len(), 1);
            assert!(pipeline.completed_evaluations[0].judge_verdict.is_none());
            assert_eq!(
                pipeline.completed_evaluations[0].final_action,
                FinalAction::Allow
            );
            assert!(pipeline.responses_judge_unavailable_pending);
            assert!(pipeline.responses_judge_unavailable_notice.is_none());
            assert!(pipeline.responses_admission_notice.is_none());
            assert!(pipeline.responses_observed_output_high_water.is_none());
            assert_eq!(output, terminal);
            {
                let store = errors.lock().unwrap();
                let reports = store.all(0, 8);
                assert_eq!(reports.len(), 2);
                assert!(
                    reports
                        .iter()
                        .all(|report| report.category == ErrorCategory::JudgeFailure)
                );
                assert_eq!(
                    reports
                        .iter()
                        .filter(|report| report.severity == ErrorSeverity::Warning)
                        .count(),
                    1
                );
                assert_eq!(
                    reports
                        .iter()
                        .filter(|report| report.severity == ErrorSeverity::Error)
                        .count(),
                    1
                );
            }
            assert!(pipeline.finish(&config).await.is_empty());
            assert!(!pipeline.responses_judge_unavailable_pending);
            server.abort();
            let _ = server.await;
        }
    }

    /// Antinomy #002 Bug #7: a framed Responses stream hitting EOF without any
    /// `response.completed` while `responses_judge_unavailable_pending` is set
    /// emits standalone assistant message lifecycle events carrying
    /// `[Judge unavailable]` WITHOUT inventing a synthetic `response.completed`.
    #[tokio::test]
    async fn antinomy_002_bug7_responses_eof_emits_standalone_judge_unavailable_notice() {
        let (mut pipeline, config) = configured();
        pipeline.responses_judge_unavailable_pending = true;
        // Stream delivered a normal framed non-terminal event, then EOF.
        let created = frame(&json!({
            "type": "response.created",
            "response": {"id": "resp-eof-notice", "status": "in_progress", "output": []}
        }));
        assert_eq!(pipeline.process_chunk(&created, &config).await, created);
        let mut eof_output = pipeline.finish(&config).await;
        assert!(
            !eof_output.is_empty(),
            "EOF must emit standalone [Judge unavailable] lifecycle events"
        );
        let events = notice_frames(&mut eof_output);
        assert!(
            events
                .iter()
                .any(|e| e["type"] == "response.output_text.delta"
                    && e["delta"] == JUDGE_UNAVAILABLE_TEXT),
            "expected [Judge unavailable] delta on EOF: {events:?}"
        );
        assert!(
            !events.iter().any(|e| matches!(
                e["type"].as_str(),
                Some("response.completed" | "response.done")
            )),
            "EOF flush must never invent a synthetic response.completed: {events:?}"
        );
        assert!(!pipeline.responses_judge_unavailable_pending);
    }
}
