//! Read-only local inspection. No router, license refresh, provider, logging
//! writer or judge is initialized along this executable path.

use std::path::Path;

use mw_core::{
    allocations::{
        AllocationKind, AllocationQuery, AllocationRuntimeError, AllocationStore,
        MAX_ALLOCATION_DOCUMENT_BYTES,
    },
    command_ast::parse_command,
    config::ModelWardenConfig,
    sensitive_file::read_sensitive_file_async,
};
use serde_json::{Value, json};

pub async fn check(
    config_path: &Path,
    command: &str,
    route: Option<&str>,
    tool: &str,
) -> Result<Value, AllocationRuntimeError> {
    // Deserialize without ConfigManager::load, which prepares license secrets.
    // Inspection has no reason to open any referenced credential document.
    let bytes = read_sensitive_file_async(config_path, MAX_ALLOCATION_DOCUMENT_BYTES)
        .await
        .map_err(|_| AllocationRuntimeError::StorageRead)?;
    let config: ModelWardenConfig = serde_json::from_slice(bytes.as_slice())
        .map_err(|_| AllocationRuntimeError::StorageRead)?;
    if !config.allocations.enabled {
        return Ok(json!({"status":"disabled", "read_only":true, "enforcement_active":false}));
    }
    let now = chrono::Utc::now();
    let store =
        crate::allocations_runtime::load_read_only(config_path, &config.allocations, now).await?;
    let workspace = Path::new(&config.wrapper_runtime.workspace_root);
    let root = if workspace.is_absolute() {
        workspace.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|_| AllocationRuntimeError::StorageRead)?
            .join(workspace)
    };
    inspect(&store, command, route, tool, &root, now)
}

pub fn inspect(
    store: &AllocationStore,
    command: &str,
    route: Option<&str>,
    tool: &str,
    workspace_root: &Path,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<Value, AllocationRuntimeError> {
    let lookup = |text: &str, kind| {
        store.lookup_kind(
            AllocationQuery {
                command: text,
                tool_name: tool,
                route_scope: route,
                context_scope: None,
                workspace_root,
                now,
                // Match inspection never authorizes unpinned learned Allow entries.
                allow_live_judge: false,
            },
            kind,
        )
    };
    let whole_exact = lookup(command, AllocationKind::Exact)?;
    let mut parts = Vec::new();
    let mut parse_error = None;
    match parse_command(command) {
        Ok(ast) => {
            for part in ast.pipelines.iter().flat_map(|pipeline| &pipeline.commands) {
                parts.push(json!({
                    "span": part.span,
                    "exact": lookup(&part.raw, AllocationKind::Exact)?,
                    "template": lookup(&part.raw, AllocationKind::Template)?,
                }));
            }
        }
        Err(error) => parse_error = Some(error),
    }
    let template_available = parse_error.is_none();
    let whole_template = if template_available {
        lookup(command, AllocationKind::Template)?
    } else {
        None
    };
    Ok(json!({
        "status":"inspected", "read_only":true, "enforcement_active":false,
        "whole_exact": whole_exact, "parts": parts, "whole_template": whole_template,
        "parse_error": parse_error,
        "template_available": template_available,
        "note":"Matches describe saved entries only. They are not a proxy safety decision, and per-part matches do not approve the containing command.",
    }))
}
