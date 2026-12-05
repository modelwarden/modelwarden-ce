use super::SafetyPipeline;
use crate::judge::JudgeEvaluator;
use mw_core::{
    arbitration::ArbitrationEngine, config::ModelWardenConfig, heuristic::HeuristicEvaluator,
    tool_access::ToolAccessPolicy, types::ToolCall,
};

impl<H: HeuristicEvaluator, J: JudgeEvaluator, A: ArbitrationEngine> SafetyPipeline<H, J, A> {
    /// Only the stdio gate calls this, using its configured server and the
    /// actual tools/call name that would be dispatched to the child.
    pub(crate) fn set_mcp_tool_access_context(&mut self, server: &str, tool: &str) {
        self.tool_access_source = (!server.is_empty()).then(|| format!("mcp:{server}"));
        self.tool_access_mcp_tool = Some(tool.to_string());
    }

    pub(super) fn tool_access_denial(
        &self,
        tool: &ToolCall,
        config: &ModelWardenConfig,
    ) -> Option<String> {
        let source = self.tool_access_source.as_deref();
        let name = if let Some(name) = self.tool_access_mcp_tool.as_deref() {
            name
        } else if source.is_some_and(|source| source.starts_with("mcp:")) {
            // This strips parser-added display qualification, not authority.
            // The reported server is never passed to the authorization engine.
            let reported = tool.provider.strip_prefix("mcp:").unwrap_or_default();
            if let Some(name) = tool.name.strip_prefix(&format!("{reported}:")) {
                name
            } else if !tool.name.contains(':') {
                tool.name.as_str()
            } else {
                return Some("tool_access_denied: ambiguous MCP tool name".into());
            }
        } else {
            tool.name.as_str()
        };
        ToolAccessPolicy::new(&config.tool_access).evaluate(name, source)
    }
}
