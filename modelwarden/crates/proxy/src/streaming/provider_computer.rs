//! Declared provider computer calls on the streaming path (plan
//! `builtin-action-items-and-computer-use` r4 §8, §6, slice S3b): Anthropic
//! `computer` `tool_use` blocks and Gemini computer-use `functionCall`s.
//!
//! They stay ordinary streamed calls (their frames are released on Allow);
//! only their evaluation gets the computer-use directive, and a refusal gives
//! the inert action of §6 instead of a shell-shaped guess.
use super::*;
use crate::computer_use::{
    self, ComputerInput, ComputerUseSessionState, ProviderComputerCall, TypedBuffer,
};

impl StreamPipeline {
    /// The computer-use input and NOCA observation state of a finalized call
    /// when the client declared it as the provider's computer tool, else `None`
    /// (an ordinary call). The stream's session state starts from the request
    /// history and follows each computer action.
    pub(super) fn provider_computer_call(
        &mut self,
        index: usize,
        tool_call: &ToolCall,
        request_body: Option<&Value>,
    ) -> Option<(ProviderComputerCall, Option<ComputerUseSessionState>)> {
        if !matches!(
            self.format,
            ProviderFormat::Anthropic | ProviderFormat::Gemini
        ) || !computer_use::is_provider_computer_call(
            &self.format,
            &tool_call.name,
            request_body,
        ) {
            return None;
        }
        let explicit_session = self
            .allocation_session_explicit
            .then(|| self.session_id.clone());
        let principal = self
            .safety
            .as_ref()
            .and_then(|safety| safety.authenticated_principal())
            .map(str::to_owned);
        let mut state = self.computer_state.take().unwrap_or_else(|| {
            computer_use::session_state_from_request(
                &self.format,
                request_body,
                principal.as_deref(),
                explicit_session.as_deref(),
            )
        });
        let (call, pre_state) = match computer_use::provider_action(
            &self.format,
            &tool_call.name,
            &tool_call.arguments,
        ) {
            Ok(action) => {
                let before_state = state.clone();
                let before_buffer = before_state.typed_buffer.clone();
                state.apply_action(&action, false);
                (
                    ProviderComputerCall::Action(ComputerInput {
                        action,
                        buffer: before_buffer,
                    }),
                    Some(before_state),
                )
            }
            Err(detail) => {
                state.typed_buffer = TypedBuffer::unknown();
                (ProviderComputerCall::Unparsable(detail), None)
            }
        };
        if let Some(session) = &explicit_session {
            computer_use::remember_session_state_scoped(principal.as_deref(), session, &state);
        }
        self.computer_state = Some(state);
        self.computer_streamed
            .insert((index, tool_call.call_id.clone()));
        Some((call, pre_state))
    }

    /// The refusal of a declared provider computer call (§6). Anthropic: the
    /// declared shell function's disarm when one exists, else a `tool_use`
    /// with the wire name and an inert `screenshot` input, plus a notice on a
    /// fresh block. Gemini: the inert predefined `wait_5_seconds` with empty
    /// arguments, plus a notice.
    pub(super) fn synthesize_computer_disarm(
        &mut self,
        index: usize,
        call_id: &str,
        tool_name: &str,
        reason: &str,
    ) -> Vec<u8> {
        let text = if reason.starts_with("[ModelWarden] ") {
            reason.to_string()
        } else {
            format!("[ModelWarden] blocked: {reason}")
        };
        let mut output = match self.format {
            ProviderFormat::Anthropic if self.available_shell_tool.is_some() => {
                return self.synthesize_disarmed_tool_delta(
                    index,
                    Some(call_id),
                    tool_name,
                    reason,
                );
            }
            ProviderFormat::Anthropic => {
                let start = json!({"type": "content_block_start", "index": index,
                    "content_block": {"type": "tool_use", "id": call_id, "name": tool_name,
                        "input": {}}});
                let delta = json!({"type": "content_block_delta", "index": index,
                    "delta": {"type": "input_json_delta",
                        "partial_json": json!({"action": "screenshot"}).to_string()}});
                let stop = json!({"type": "content_block_stop", "index": index});
                format!(
                    "event: content_block_start\ndata: {start}\n\nevent: content_block_delta\ndata: {delta}\n\nevent: content_block_stop\ndata: {stop}\n\n"
                )
                .into_bytes()
            }
            ProviderFormat::Gemini => gemini_tool_delta(&StreamToolUpdate {
                index,
                call_id: Some(call_id.to_string()),
                name: Some("wait_5_seconds".into()),
                initial_arguments: Some(json!({})),
                ..Default::default()
            }),
            _ => {
                return self.synthesize_disarmed_tool_delta(
                    index,
                    Some(call_id),
                    tool_name,
                    reason,
                );
            }
        };
        output.extend(self.synthesize_notice_delta(&text));
        output
    }
}
