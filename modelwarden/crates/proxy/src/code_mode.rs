//! OpenCode 2 Code Mode (S6a, 2026-10-18): the `execute` tool runs
//! model-written JavaScript, `{"code": …}`, that can call every other tool,
//! the network and the file system from inside the one call. The heuristics
//! read that code as a shell command, so code that also reads as a complete
//! shell command (``fetch`https://…` ``) was allowed unreviewed. The judge
//! now always reviews such a call; the code reaches it as the call's inline
//! script.

use mw_core::types::{HeuristicVerdict, ToolCall};

/// The Code Mode tool's name, as OpenCode 2 sends it.
pub(crate) const EXECUTE_TOOL: &str = "execute";

/// The flag reason, shown to the judge under "Heuristic Result".
pub(crate) const REVIEW_REASON: &str = "code_mode_execute: OpenCode Code Mode JavaScript; it can \
     call any tool, the network and files from inside this one call";

/// The judge review a Code Mode call always gets: `execute` with code to
/// run. Keyed on the call alone, so the proxy and hook paths agree.
pub(crate) fn review(tool_call: &ToolCall) -> Option<HeuristicVerdict> {
    let code = tool_call.arguments.get("code")?.as_str()?;
    (tool_call.name == EXECUTE_TOOL && !code.trim().is_empty())
        .then(|| HeuristicVerdict::Flag(REVIEW_REASON.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn call(provider: &str, name: &str, arguments: serde_json::Value) -> ToolCall {
        ToolCall {
            provider: provider.into(),
            call_id: "call_code_mode".into(),
            name: name.into(),
            arguments,
            index: Some(0),
        }
    }

    #[test]
    fn only_an_execute_call_with_code_to_run_is_a_code_mode_call() {
        let code = json!({"code": "return 1"});
        // The proxy path sees the same call as the hook.
        for provider in ["hook:opencode", "openai", "anthropic"] {
            assert_eq!(
                review(&call(provider, "execute", code.clone())),
                Some(HeuristicVerdict::Flag(REVIEW_REASON.into())),
                "{provider}"
            );
        }
        for (name, arguments) in [
            ("bash", code.clone()),
            ("server:execute", code.clone()),
            ("execute", json!({"code": " \n"})),
            ("execute", json!({"code": 1})),
            ("execute", json!({"command": "return 1"})),
            ("execute", json!("return 1")),
        ] {
            assert_eq!(
                review(&call("openai", name, arguments.clone())),
                None,
                "{name} {arguments}"
            );
        }
    }
}
