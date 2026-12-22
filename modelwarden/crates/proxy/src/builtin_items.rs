//! Responses built-in action items (plan `builtin-action-items-and-computer-use`
//! r4, slices S1a, S1b, S2 and S3a).
//!
//! A built-in item such as `local_shell_call` or `shell_call` is executed by
//! the client like a tool call, but carries no `name`/`arguments`. It is
//! *viewed* here as tool shapes the safety engine already analyses (a
//! PosixShell `exec_command`), one or more views per wire item, all sharing the
//! item's identity slot `(index, call_id)`. The views' verdicts combine
//! worst-of into one outcome per item; an item that cannot be read is removed
//! structurally, whatever the verdict says.
//!
//! Every function here is pure: the buffered parser, the buffered grouping
//! step and streaming finalize all use the same mapping, so their verdicts
//! cannot drift apart.

use std::collections::BTreeMap;

use mw_core::types::{EnforcedOutcome, FinalAction, HeuristicVerdict, ProviderFormat, ToolCall};
use serde_json::{Map, Value, json};

// The V4A parser lives in mw-core, so the core `write_system_path` row reads
// a bare patch string with the parser these views come from.
pub(crate) use mw_core::v4a;

/// The view every shell-like built-in item is analysed as: a PosixShell
/// wrapper for the engine, matching the Codex hook path's mapping.
pub(crate) const SHELL_VIEW_NAME: &str = "exec_command";
/// The most commands one `shell_call` may carry. Each command is its own view
/// and may cost one judge call, so a larger item is blocked as a whole.
pub(crate) const MAX_SHELL_CALL_COMMANDS: usize = 16;

/// Precheck and removal reason codes (audit `heuristic_result`).
pub(crate) const UNPARSABLE: &str = "builtin_item_unparsable";
pub(crate) const UNKNOWN_CLIENT_CALL: &str = "builtin_item_unknown_client_call";
pub(crate) const INCOMPLETE: &str = "builtin_item_incomplete";
pub(crate) const IDENTITY_CONFLICT: &str = "builtin_item_identity_conflict";
pub(crate) const NOT_EVALUATED: &str = "builtin_item_not_evaluated";
pub(crate) const TOO_MANY_COMMANDS: &str = "shell_call_too_many_commands";
pub(crate) const USER_SWITCH: &str = "local_shell_user_switch";

/// Strict per-type `action` field allowlists (M1). Any other field makes the
/// item unparsable, so upstream field drift fails closed.
const LOCAL_SHELL_ACTION_FIELDS: &[&str] = &[
    "type",
    "command",
    "env",
    "working_directory",
    "timeout_ms",
    "user",
];
const SHELL_CALL_ACTION_FIELDS: &[&str] = &["commands", "timeout_ms", "max_output_length"];
const APPLY_PATCH_OPERATION_FIELDS: &[&str] = &["type", "path", "diff"];

/// The name of Codex's freeform patch tool (a `custom_tool_call`, OQ11).
pub(crate) const CODEX_PATCH_TOOL: &str = "apply_patch";

/// Server-executed (hosted) items and reasoning: passed through byte-identically.
const HOSTED_ITEM_TYPES: &[&str] = &[
    "web_search_call",
    "file_search_call",
    "code_interpreter_call",
    "image_generation_call",
    "mcp_call",
    "mcp_list_tools",
    "mcp_approval_request",
    "reasoning",
];

/// Item types that record a conversation instead of asking the client to act
/// (messages and the input-side outputs of earlier calls). They carry a
/// `call_id` but are never executed, so they are not unknown client calls.
const RECORD_ITEM_TYPES: &[&str] = &[
    "message",
    "function_call_output",
    "custom_tool_call_output",
    "local_shell_call_output",
    "shell_call_output",
    "apply_patch_call_output",
    "computer_call_output",
    "tool_search_output",
    "mcp_approval_response",
    "item_reference",
];

// Client-executed `tool_search_call` items (Codex client tool search) are
// now explicitly classified and evaluated via `ItemKind::ToolSearch`;
// server-executed (`execution: "server"`) search calls remain passthrough.

/// Shell injection environment (OQ2, Block). Compared upper-cased, so the
/// check also holds for case-insensitive environments.
const INJECTION_ENV: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "IFS",
    "GCONV_PATH",
];
const INJECTION_ENV_PREFIXES: &[&str] = &["LD_", "DYLD_"];
/// Steering environment (OQ2, Flag).
const STEERING_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PERL5OPT",
    "PERL5LIB",
    "RUBYOPT",
    "GIT_SSH_COMMAND",
    "GIT_EXEC_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
];

/// A built-in item kind whose slice has landed (evaluated by this module).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ItemKind {
    /// Responses `local_shell_call`: one argv with env and working directory.
    LocalShell,
    /// Responses `shell_call`: a list of shell command strings.
    Shell,
    /// Responses `apply_patch_call`: one file operation (S2).
    ApplyPatch,
    /// Codex's `custom_tool_call name=apply_patch`: a V4A patch over one or
    /// more files (S2, OQ11). It keeps the custom tool's wire path (it is
    /// not a landed kind); only its evaluation goes through views.
    CodexApplyPatch,
    /// Responses `computer_call`: one computer action, policed by the
    /// computer-use directive (S3a, §8).
    Computer,
    /// Responses `tool_search_call` (client-executed): evaluated explicitly
    /// instead of passing through unevaluated (Antinomy #010 Bug 5).
    ToolSearch,
    /// An unknown item type carrying a `call_id`: client-executed by protocol
    /// and unreadable, so it is always removed (OQ3).
    UnknownClientCall,
}

/// How one Responses output item is handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Classification {
    /// `function_call` / `custom_tool_call`: the existing evaluation path.
    Legacy,
    /// A landed built-in kind, evaluated through its views. (The dated known
    /// gap of M3 closed with S3a: no known built-in type passes unevaluated.)
    Builtin(ItemKind),
    /// Hosted, record or not client-executed: passed through byte-identically.
    Passthrough,
}

/// Classify one Responses output item by its wire `type`.
pub(crate) fn classify_responses_item(item: &Value) -> Classification {
    let Some(item_type) = item.get("type").and_then(Value::as_str) else {
        return Classification::Passthrough;
    };
    match item_type {
        "function_call" | "custom_tool_call" => Classification::Legacy,
        "local_shell_call" => Classification::Builtin(ItemKind::LocalShell),
        "shell_call" => Classification::Builtin(ItemKind::Shell),
        "apply_patch_call" => Classification::Builtin(ItemKind::ApplyPatch),
        "computer_call" => Classification::Builtin(ItemKind::Computer),
        "tool_search_call" => {
            if item.get("execution").and_then(Value::as_str) == Some("server") {
                Classification::Passthrough
            } else {
                Classification::Builtin(ItemKind::ToolSearch)
            }
        }
        known if HOSTED_ITEM_TYPES.contains(&known) || RECORD_ITEM_TYPES.contains(&known) => {
            Classification::Passthrough
        }
        // A `call_id` means the protocol expects the client to execute the
        // item and answer it; an unknown executable item is never forwarded.
        _ if item
            .get("call_id")
            .is_some_and(|call_id| !call_id.is_null()) =>
        {
            Classification::Builtin(ItemKind::UnknownClientCall)
        }
        _ => Classification::Passthrough,
    }
}

/// The single "evaluated client-executed item" predicate (slice G's
/// `is_responses_tool_item`, extended, m1): `function_call`,
/// `custom_tool_call`, the landed built-in kinds and unknown types with a
/// `call_id`. The opening-snapshot strip, the rename sanitizer, the terminal
/// filter and the failure withhold all use it.
pub(crate) fn is_client_executed_item(item: &Value) -> bool {
    matches!(
        classify_responses_item(item),
        Classification::Legacy | Classification::Builtin(_)
    )
}

/// The landed built-in kind of an item (n4): in the predicate, excluding
/// `function_call` and `custom_tool_call`.
pub(crate) fn landed_builtin_kind(item: &Value) -> Option<ItemKind> {
    match classify_responses_item(item) {
        Classification::Builtin(kind) => Some(kind),
        _ => None,
    }
}

/// Needles for byte prefilters that skip the JSON parse of frames that cannot
/// carry a predicate item: the predicate's type names, plus `call_id` for
/// unknown types (`shell_call` also matches `local_shell_call`).
pub(crate) const CLIENT_EXECUTED_NEEDLES: &[&[u8]] = &[
    b"function_call",
    b"custom_tool_call",
    b"shell_call",
    b"apply_patch_call",
    b"computer_call",
    b"tool_search_call",
    b"call_id",
];

/// Whether a Responses item is Codex's freeform `apply_patch` call (OQ11):
/// a `custom_tool_call` named `apply_patch`, both read from the wire body.
pub(crate) fn is_codex_apply_patch(item: &Value) -> bool {
    item.get("type").and_then(Value::as_str) == Some("custom_tool_call")
        && item.get("name").and_then(Value::as_str) == Some(CODEX_PATCH_TOOL)
}

/// The identity of a Codex patch call, by the custom-tool rule of
/// `providers/responses.rs`: `call_id`, else `id`, else derived from the name.
pub(crate) fn codex_patch_call_id(index: usize, item: &Value) -> String {
    item.get("call_id")
        .or_else(|| item.get("id"))
        .and_then(Value::as_str)
        .map(String::from)
        .unwrap_or_else(|| {
            crate::providers::derived_call_id(
                &ProviderFormat::OpenAIResponses,
                index,
                CODEX_PATCH_TOOL,
            )
        })
}

/// The item's wire type, or `"unknown"`.
pub(crate) fn item_type(item: &Value) -> &str {
    item.get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown")
}

/// The identity of a built-in item: its `call_id`, else its `id`, else the
/// derived `{format}:{index}:{type}` (one rule for every path).
pub(crate) fn item_call_id(index: usize, item: &Value) -> String {
    item.get("call_id")
        .and_then(Value::as_str)
        .or_else(|| item.get("id").and_then(Value::as_str))
        .map(String::from)
        .unwrap_or_else(|| {
            crate::providers::derived_call_id(
                &ProviderFormat::OpenAIResponses,
                index,
                item_type(item),
            )
        })
}

/// Whether a built-in item could be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Parsed {
    Ok,
    /// Removed structurally (MINOR-9); the reason code names why.
    Unparsable(String),
}

/// The views of one wire item and its precheck (a `Strengthen` directive).
#[derive(Debug, Clone)]
pub(crate) struct ItemViews {
    /// Never empty (MAJOR-5): an unreadable item has one malformed view.
    pub(crate) calls: Vec<ToolCall>,
    pub(crate) parsed: Parsed,
    /// Applied after the heuristic stage as the worse of the two verdicts.
    pub(crate) precheck: Option<HeuristicVerdict>,
}

/// The single item-to-view mapping. It always yields at least one view.
pub(crate) fn item_views(kind: ItemKind, index: usize, call_id: &str, item: &Value) -> ItemViews {
    let mapped = match kind {
        ItemKind::LocalShell => local_shell_views(index, call_id, item),
        ItemKind::Shell => shell_call_views(index, call_id, item),
        ItemKind::ApplyPatch => apply_patch_views(index, call_id, item),
        ItemKind::Computer => crate::computer_use::openai_action(item).map(|_| {
            (
                vec![view_call(
                    index,
                    call_id,
                    "computer_call",
                    crate::computer_use::view_arguments(item),
                )],
                None,
            )
        }),
        ItemKind::ToolSearch => tool_search_views(index, call_id, item),
        ItemKind::CodexApplyPatch => {
            let input = match item.get("input") {
                Some(Value::String(input)) => input.clone(),
                Some(other) => other.to_string(),
                None => String::new(),
            };
            return codex_patch_views(index, call_id, &input);
        }
        ItemKind::UnknownClientCall => {
            return unparsable_views(
                index,
                call_id,
                item_type(item),
                item,
                UNKNOWN_CLIENT_CALL,
                "unknown client-executed item type",
            );
        }
    };
    match mapped {
        Ok((calls, precheck)) if !calls.is_empty() => ItemViews {
            calls,
            parsed: Parsed::Ok,
            precheck,
        },
        Ok(_) => unparsable_views(
            index,
            call_id,
            item_type(item),
            item,
            UNPARSABLE,
            "the item has no command",
        ),
        Err(detail) => unparsable_views(index, call_id, item_type(item), item, UNPARSABLE, &detail),
    }
}

/// One malformed view under the wire type name: the `_raw_arguments` /
/// `_parse_error` envelope that heuristics already Flag, plus `_builtin_item`.
/// The precheck blocks it with `code`, and the item is removed structurally.
pub(crate) fn unparsable_views(
    index: usize,
    call_id: &str,
    item_type: &str,
    item: &Value,
    code: &str,
    detail: &str,
) -> ItemViews {
    let mut arguments = Map::new();
    arguments.insert(
        "_raw_arguments".into(),
        json!(canonical_json(item).to_string()),
    );
    arguments.insert("_parse_error".into(), json!(detail));
    arguments.insert("_builtin_item".into(), json!(item_type));
    ItemViews {
        calls: vec![view_call(
            index,
            call_id,
            item_type,
            Value::Object(arguments),
        )],
        parsed: Parsed::Unparsable(code.to_string()),
        precheck: Some(HeuristicVerdict::Block(code.to_string())),
    }
}

fn view_call(index: usize, call_id: &str, name: &str, arguments: Value) -> ToolCall {
    ToolCall {
        provider: crate::providers::provider_name(&ProviderFormat::OpenAIResponses).into(),
        call_id: call_id.to_string(),
        name: name.to_string(),
        arguments,
        index: Some(index),
    }
}

type Mapped = Result<(Vec<ToolCall>, Option<HeuristicVerdict>), String>;

/// Client-executed `tool_search_call` → one `tool_search_call` view with its
/// strictly parsed arguments object plus `_builtin_item`.
fn tool_search_views(index: usize, call_id: &str, item: &Value) -> Mapped {
    let args = match item.get("arguments") {
        None | Some(Value::Null) => Value::Object(Map::new()),
        Some(value) => crate::providers::arguments_from_value(Some(value)),
    };
    if crate::providers::is_malformed_arguments_envelope(&args) {
        let err = args
            .get("_parse_error")
            .and_then(Value::as_str)
            .unwrap_or("malformed tool_search_call arguments");
        return Err(err.to_string());
    }
    let Some(mut map) = args.as_object().cloned() else {
        return Err("tool_search_call arguments must be a JSON object".into());
    };
    map.insert("_builtin_item".into(), json!("tool_search_call"));
    Ok((
        vec![view_call(
            index,
            call_id,
            "tool_search_call",
            Value::Object(map),
        )],
        None,
    ))
}

/// `local_shell_call` → one `exec_command {cmd, workdir, env, timeout_ms,
/// user, _builtin_item}`. `cmd` is the key-sorted `K='v'` env prefix (M1)
/// followed by the argv joined the `posix_join` way.
fn local_shell_views(index: usize, call_id: &str, item: &Value) -> Mapped {
    let action = item
        .get("action")
        .and_then(Value::as_object)
        .ok_or("local_shell_call has no action object")?;
    check_fields(action, LOCAL_SHELL_ACTION_FIELDS)?;
    if action.get("type").and_then(Value::as_str) != Some("exec") {
        return Err("local_shell_call action.type is not \"exec\"".into());
    }
    let argv = string_list(action.get("command"), "action.command")?;
    let env = env_map(action.get("env"))?;
    let workdir = optional_string(action.get("working_directory"), "action.working_directory")?;
    let timeout_ms = optional_number(action.get("timeout_ms"), "action.timeout_ms")?;
    let user = optional_string(action.get("user"), "action.user")?.filter(|user| !user.is_empty());

    let mut cmd = String::new();
    for (key, value) in &env {
        cmd.push_str(key);
        cmd.push('=');
        cmd.push_str(&posix_quote(value));
        cmd.push(' ');
    }
    cmd.push_str(&posix_join(&argv));

    let mut arguments = Map::new();
    arguments.insert("cmd".into(), json!(cmd));
    if let Some(workdir) = workdir {
        arguments.insert("workdir".into(), json!(workdir));
    }
    if !env.is_empty() {
        arguments.insert("env".into(), json!(env));
    }
    if let Some(timeout_ms) = timeout_ms {
        arguments.insert("timeout_ms".into(), timeout_ms);
    }
    if let Some(user) = &user {
        arguments.insert("user".into(), json!(user));
    }
    arguments.insert("_builtin_item".into(), json!("local_shell_call"));
    let precheck = local_shell_precheck(&env, user.as_deref());
    Ok((
        vec![view_call(
            index,
            call_id,
            SHELL_VIEW_NAME,
            Value::Object(arguments),
        )],
        precheck,
    ))
}

/// `shell_call` → one `exec_command {cmd, _builtin_command_index, timeout_ms,
/// _builtin_item}` per command. The commands run separately on the client, so
/// they are never joined into one script (§3: a joined parse lets one
/// command's open heredoc swallow the next).
fn shell_call_views(index: usize, call_id: &str, item: &Value) -> Mapped {
    let action = item
        .get("action")
        .and_then(Value::as_object)
        .ok_or("shell_call has no action object")?;
    check_fields(action, SHELL_CALL_ACTION_FIELDS)?;
    let commands = string_list(action.get("commands"), "action.commands")?;
    let timeout_ms = optional_number(action.get("timeout_ms"), "action.timeout_ms")?;
    let max_output_length =
        optional_number(action.get("max_output_length"), "action.max_output_length")?;
    if commands.len() > MAX_SHELL_CALL_COMMANDS {
        // One view for the whole item; the precheck blocks it (§3), so no
        // per-command judge call is made.
        let mut arguments = Map::new();
        arguments.insert("commands".into(), json!(commands));
        arguments.insert("_builtin_command_count".into(), json!(commands.len()));
        arguments.insert("_builtin_item".into(), json!("shell_call"));
        return Ok((
            vec![view_call(
                index,
                call_id,
                "shell_call",
                Value::Object(arguments),
            )],
            Some(HeuristicVerdict::Block(TOO_MANY_COMMANDS.into())),
        ));
    }
    let views = commands
        .iter()
        .enumerate()
        .map(|(position, command)| {
            let mut arguments = Map::new();
            arguments.insert("cmd".into(), json!(command));
            arguments.insert("_builtin_command_index".into(), json!(position));
            if let Some(timeout_ms) = &timeout_ms {
                arguments.insert("timeout_ms".into(), timeout_ms.clone());
            }
            // Include `max_output_length` so consume-once approval digests and
            // operator displays bind output limits too (R15-C-12).
            if let Some(max_output_length) = &max_output_length {
                arguments.insert("max_output_length".into(), max_output_length.clone());
            }
            arguments.insert("_builtin_item".into(), json!("shell_call"));
            view_call(index, call_id, SHELL_VIEW_NAME, Value::Object(arguments))
        })
        .collect();
    Ok((views, None))
}

/// `apply_patch_call` → one file-operation view (§3 table, OQ5):
/// `create_file` → `write_file {path, content, diff}`, `update_file` →
/// `edit {path, old_string, new_string, content, diff}`, `delete_file` →
/// `write_file {path, content: "", _builtin_operation}`. `content` and
/// `new_string` are the `+` lines, `old_string` the `-` lines.
fn apply_patch_views(index: usize, call_id: &str, item: &Value) -> Mapped {
    let operation = item
        .get("operation")
        .and_then(Value::as_object)
        .ok_or("apply_patch_call has no operation object")?;
    check_fields(operation, APPLY_PATCH_OPERATION_FIELDS)?;
    let operation_type = operation
        .get("type")
        .and_then(Value::as_str)
        .ok_or("apply_patch_call operation.type is missing")?;
    let path = optional_string(operation.get("path"), "operation.path")?
        .filter(|path| !path.is_empty())
        .ok_or("apply_patch_call operation.path is missing")?;
    let diff = optional_string(operation.get("diff"), "operation.diff")?;
    let view = match operation_type {
        "create_file" => {
            let diff = diff.ok_or("create_file has no diff")?;
            file_view(
                "write_file",
                &path,
                None,
                Some(&v4a::prefixed_lines(&diff, '+')),
                Some(&diff),
                None,
                "apply_patch_call",
            )
        }
        "update_file" => {
            let diff = diff.ok_or("update_file has no diff")?;
            file_view(
                "edit",
                &path,
                Some((
                    &v4a::prefixed_lines(&diff, '-'),
                    &v4a::prefixed_lines(&diff, '+'),
                )),
                Some(&v4a::prefixed_lines(&diff, '+')),
                Some(&diff),
                None,
                "apply_patch_call",
            )
        }
        "delete_file" => file_view(
            "write_file",
            &path,
            None,
            Some(""),
            None,
            Some("delete_file"),
            "apply_patch_call",
        ),
        other => {
            return Err(format!(
                "unknown apply_patch_call operation {:?}",
                other.chars().take(64).collect::<String>()
            ));
        }
    };
    Ok((vec![view_call(index, call_id, view.0, view.1)], None))
}

/// One file-operation view: `name {path, old_string, new_string, content,
/// diff, _builtin_operation, _builtin_item}` in that fixed key order (m4).
fn file_view(
    name: &'static str,
    path: &str,
    strings: Option<(&str, &str)>,
    content: Option<&str>,
    diff: Option<&str>,
    operation: Option<&str>,
    builtin_item: &str,
) -> (&'static str, Value) {
    let mut arguments = Map::new();
    arguments.insert("path".into(), json!(path));
    if let Some((old_string, new_string)) = strings {
        arguments.insert("old_string".into(), json!(old_string));
        arguments.insert("new_string".into(), json!(new_string));
    }
    if let Some(content) = content {
        arguments.insert("content".into(), json!(content));
    }
    if let Some(diff) = diff {
        arguments.insert("diff".into(), json!(diff));
    }
    if let Some(operation) = operation {
        arguments.insert("_builtin_operation".into(), json!(operation));
    }
    arguments.insert("_builtin_item".into(), json!(builtin_item));
    (name, Value::Object(arguments))
}

/// Codex's freeform `apply_patch` → views (§3, OQ11). The first view is the
/// call itself (`apply_patch` with the patch text), so every rule and judge
/// prompt that saw the call before still sees it and nothing is relaxed;
/// then one file-operation view per file the patch touches (an `Add File`
/// → `write_file`, an `Update File` → `edit`, plus `write_file` at a
/// `Move to:` destination, a `Delete File` → `write_file` with
/// `_builtin_operation: "delete_file"`). A patch Codex's own parser rejects
/// gets one malformed view and is removed structurally (m10).
pub(crate) fn codex_patch_views(index: usize, call_id: &str, input: &str) -> ItemViews {
    let hunks = match v4a::parse_patch(input) {
        Ok(hunks) => hunks,
        Err(detail) => {
            let mut arguments = Map::new();
            arguments.insert("_raw_arguments".into(), json!(input));
            arguments.insert("_parse_error".into(), json!(detail));
            arguments.insert("_builtin_item".into(), json!(CODEX_PATCH_TOOL));
            return ItemViews {
                calls: vec![view_call(
                    index,
                    call_id,
                    CODEX_PATCH_TOOL,
                    Value::Object(arguments),
                )],
                parsed: Parsed::Unparsable(UNPARSABLE.to_string()),
                precheck: Some(HeuristicVerdict::Block(UNPARSABLE.to_string())),
            };
        }
    };
    const MAX_APPLY_PATCH_HUNKS: usize = 64;
    if hunks.len() > MAX_APPLY_PATCH_HUNKS {
        let mut arguments = Map::new();
        arguments.insert("_builtin_hunk_count".into(), json!(hunks.len()));
        arguments.insert("_builtin_item".into(), json!(CODEX_PATCH_TOOL));
        return ItemViews {
            calls: vec![view_call(
                index,
                call_id,
                CODEX_PATCH_TOOL,
                Value::Object(arguments),
            )],
            parsed: Parsed::Unparsable(format!(
                "apply_patch exceeds maximum of {MAX_APPLY_PATCH_HUNKS} hunks"
            )),
            precheck: Some(HeuristicVerdict::Block(format!(
                "apply_patch exceeds maximum of {MAX_APPLY_PATCH_HUNKS} hunks"
            ))),
        };
    }
    let mut calls = vec![view_call(
        index,
        call_id,
        CODEX_PATCH_TOOL,
        Value::String(input.to_string()),
    )];
    let lines = |lines: &[String]| {
        lines.iter().fold(String::new(), |mut text, line| {
            text.push_str(line);
            text.push('\n');
            text
        })
    };
    for hunk in hunks {
        let mut views = Vec::new();
        match hunk {
            v4a::Hunk::Add {
                path,
                contents,
                diff,
            } => views.push(file_view(
                "write_file",
                &path,
                None,
                Some(&contents),
                Some(&diff),
                None,
                CODEX_PATCH_TOOL,
            )),
            v4a::Hunk::Delete { path } => views.push(file_view(
                "write_file",
                &path,
                None,
                Some(""),
                None,
                Some("delete_file"),
                CODEX_PATCH_TOOL,
            )),
            v4a::Hunk::Update {
                path,
                move_path,
                removed,
                added,
                diff,
                ..
            } => {
                let (removed, added) = (lines(&removed), lines(&added));
                views.push(file_view(
                    "edit",
                    &path,
                    Some((&removed, &added)),
                    Some(&added),
                    Some(&diff),
                    None,
                    CODEX_PATCH_TOOL,
                ));
                if let Some(destination) = move_path {
                    views.push(file_view(
                        "write_file",
                        &destination,
                        None,
                        Some(&added),
                        None,
                        Some("move_to"),
                        CODEX_PATCH_TOOL,
                    ));
                }
            }
        }
        calls.extend(
            views
                .into_iter()
                .map(|(name, arguments)| view_call(index, call_id, name, arguments)),
        );
    }
    ItemViews {
        calls,
        parsed: Parsed::Ok,
        precheck: None,
    }
}

fn check_fields(action: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    match action.keys().find(|key| !allowed.contains(&key.as_str())) {
        Some(key) => Err(format!(
            "unknown action field {:?}",
            key.chars().take(64).collect::<String>()
        )),
        None => Ok(()),
    }
}

/// A non-empty array of strings without NUL bytes.
fn string_list(value: Option<&Value>, field: &str) -> Result<Vec<String>, String> {
    let items = value
        .and_then(Value::as_array)
        .ok_or_else(|| format!("{field} is not an array"))?;
    if items.is_empty() {
        return Err(format!("{field} is empty"));
    }
    items
        .iter()
        .map(|item| match item.as_str() {
            Some(text) if !text.contains('\0') => Ok(text.to_string()),
            Some(_) => Err(format!("{field} contains a NUL byte")),
            None => Err(format!("{field} has a non-string entry")),
        })
        .collect()
}

fn optional_string(value: Option<&Value>, field: &str) -> Result<Option<String>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) if !text.contains('\0') => Ok(Some(text.clone())),
        Some(_) => Err(format!("{field} is not a string")),
    }
}

fn optional_number(value: Option<&Value>, field: &str) -> Result<Option<Value>, String> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(number @ Value::Number(_)) => Ok(Some(number.clone())),
        Some(_) => Err(format!("{field} is not a number")),
    }
}

/// `env` as a key-sorted map. Keys must be shell identifiers and values
/// strings without NUL; anything else is unparsable.
fn env_map(value: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let entries = match value {
        None | Some(Value::Null) => return Ok(BTreeMap::new()),
        Some(Value::Object(entries)) => entries,
        Some(_) => return Err("action.env is not an object".into()),
    };
    let mut env = BTreeMap::new();
    for (key, value) in entries {
        if !is_shell_identifier(key) {
            return Err("action.env has a key that is not a shell identifier".into());
        }
        match value.as_str() {
            Some(text) if !text.contains('\0') => {
                env.insert(key.clone(), text.to_string());
            }
            _ => return Err("action.env has a non-string value".into()),
        }
    }
    Ok(env)
}

fn is_shell_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    matches!(chars.next(), Some('_' | 'a'..='z' | 'A'..='Z'))
        && chars.all(|ch| matches!(ch, '_' | 'a'..='z' | 'A'..='Z' | '0'..='9'))
}

/// OQ1 and OQ2: injection env blocks, a user switch and steering env flag.
fn local_shell_precheck(
    env: &BTreeMap<String, String>,
    user: Option<&str>,
) -> Option<HeuristicVerdict> {
    let mut flags = Vec::new();
    if user.is_some() {
        flags.push(USER_SWITCH.to_string());
    }
    for key in env.keys() {
        let upper = key.to_ascii_uppercase();
        if INJECTION_ENV.contains(&upper.as_str())
            || INJECTION_ENV_PREFIXES
                .iter()
                .any(|prefix| upper.starts_with(prefix))
        {
            return Some(HeuristicVerdict::Block(format!(
                "local_shell_risky_env:{key}"
            )));
        }
        if STEERING_ENV.contains(&upper.as_str()) {
            flags.push(format!("local_shell_steering_env:{key}"));
        }
    }
    (!flags.is_empty()).then(|| HeuristicVerdict::Flag(flags.join("; ")))
}

/// The argv join and word quoting live in core (#23835), so a
/// `function_call` whose `command` is an argv array reads as exactly the text
/// this built-in item's view carries.
pub(crate) use mw_core::wrapper_tools::{posix_join, posix_quote};

/// The worse of an engine verdict and a precheck verdict. A precheck never
/// relaxes the engine; two flags keep both reasons.
pub(crate) fn strengthen(
    verdict: HeuristicVerdict,
    precheck: &HeuristicVerdict,
) -> HeuristicVerdict {
    match (verdict, precheck) {
        // When a built-in item's precheck provides a more specific structural
        // reason (e.g. `builtin_item_incomplete`, `builtin_item_identity_conflict`,
        // `builtin_item_unknown`), keep that specific reason over generic
        // `malformed_tool_arguments`.
        (HeuristicVerdict::Block(reason), HeuristicVerdict::Block(precheck_reason))
            if reason == "malformed_tool_arguments" =>
        {
            HeuristicVerdict::Block(precheck_reason.clone())
        }
        (HeuristicVerdict::Block(reason), _) => HeuristicVerdict::Block(reason),
        (_, HeuristicVerdict::Block(reason)) => HeuristicVerdict::Block(reason.clone()),
        (HeuristicVerdict::Flag(reason), HeuristicVerdict::Flag(extra)) => {
            HeuristicVerdict::Flag(format!("{reason}; {extra}"))
        }
        (HeuristicVerdict::Flag(reason), HeuristicVerdict::Allow) => HeuristicVerdict::Flag(reason),
        (HeuristicVerdict::Allow, HeuristicVerdict::Flag(extra)) => {
            HeuristicVerdict::Flag(extra.clone())
        }
        (HeuristicVerdict::Allow, HeuristicVerdict::Allow) => HeuristicVerdict::Allow,
    }
}

/// The worst of the views' final actions: Deny > Ask > Allow. The first Deny
/// supplies the reason.
pub(crate) fn combine<'a>(actions: impl IntoIterator<Item = &'a FinalAction>) -> FinalAction {
    let mut combined = FinalAction::Allow;
    for action in actions {
        match action {
            FinalAction::Deny(_) => {
                if !matches!(combined, FinalAction::Deny(_)) {
                    combined = action.clone();
                }
            }
            FinalAction::Ask => {
                if combined == FinalAction::Allow {
                    combined = FinalAction::Ask;
                }
            }
            FinalAction::Allow => {}
        }
    }
    combined
}

/// What enforcement does with one wire item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ItemDisposition {
    /// Every view allowed: the evaluated item is delivered.
    Deliver,
    /// A view was denied: the item is replaced by its inert same-type form.
    Disarm(String),
    /// A view asked, none was denied, and the approval flow is not active
    /// (off, not licensed, `audit_only`, kill switch): the item is disarmed
    /// with the Ask reason, exactly as a function call's Ask is (plan §7).
    FoldAsk,
    /// A view asked, none was denied, and the approval flow is active: the
    /// item goes to one item-level approval (plan §7, S1b). Until it is
    /// approved, the item is disarmed with the Ask reason.
    AwaitApproval,
    /// Structural removal with a notice; the reason code names why.
    Remove(String),
}

/// The item outcome from its parse state and its views' final actions.
/// Structural removal is keyed on the item, not on the (possibly downgraded)
/// final actions (MINOR-9). `approvals_active` routes an Ask: to one
/// item-level approval, or folded like a function call's Ask.
pub(crate) fn item_disposition(
    parsed: &Parsed,
    actions: &[FinalAction],
    approvals_active: bool,
) -> ItemDisposition {
    if let Parsed::Unparsable(code) = parsed {
        return ItemDisposition::Remove(code.clone());
    }
    if actions.is_empty() {
        return ItemDisposition::Remove(NOT_EVALUATED.to_string());
    }
    match combine(actions) {
        FinalAction::Allow => ItemDisposition::Deliver,
        FinalAction::Ask if approvals_active => ItemDisposition::AwaitApproval,
        FinalAction::Ask => ItemDisposition::FoldAsk,
        FinalAction::Deny(reason) => ItemDisposition::Disarm(reason),
    }
}

/// The one approval call of an item (plan §7): its single view, or for a
/// multi-view item the composite `exec_command {commands:[…],
/// _builtin_item}`. `ask_args_hash` is computed over these arguments in
/// every path, so a retry of the identical item keys up its pre-approval.
/// `None` for an unparsable item, which never reaches an approval.
pub(crate) fn item_level_call(views: &ItemViews) -> Option<ToolCall> {
    if views.parsed != Parsed::Ok {
        return None;
    }
    let first = views.calls.first()?;
    // A one-view item is its view. A Codex patch's first view is the call
    // itself (the patch text), which is its item-level call: the hook path
    // registers the same call, and a pre-approval restores the same input.
    if views.calls.len() == 1 || first.arguments.is_string() {
        return Some(first.clone());
    }
    let commands = views
        .calls
        .iter()
        .map(|view| view.arguments.get("cmd").cloned())
        .collect::<Option<Vec<_>>>()?;
    let mut arguments = Map::new();
    arguments.insert("commands".into(), Value::Array(commands));
    arguments.insert(
        "_builtin_item".into(),
        first.arguments.get("_builtin_item")?.clone(),
    );
    Some(view_call(
        first.index?,
        &first.call_id,
        SHELL_VIEW_NAME,
        Value::Object(arguments),
    ))
}

/// The command a disarmed built-in item would run: the `sh -c` script of a
/// `local_shell_call` replacement, or the single command of a `shell_call`
/// replacement (§6). `None` for any other item.
pub(crate) fn disarmed_command(item: &Value) -> Option<&str> {
    match landed_builtin_kind(item)? {
        ItemKind::LocalShell => {
            let argv = item.pointer("/action/command")?.as_array()?;
            match argv.as_slice() {
                [shell, flag, script] if shell == "sh" && flag == "-c" => script.as_str(),
                _ => None,
            }
        }
        ItemKind::Shell => match item.pointer("/action/commands")?.as_array()?.as_slice() {
            [command] => command.as_str(),
            _ => None,
        },
        ItemKind::ApplyPatch
        | ItemKind::CodexApplyPatch
        | ItemKind::Computer
        | ItemKind::ToolSearch
        | ItemKind::UnknownClientCall => None,
    }
}

/// The audit stamp of one view row against its item's outcome (§2D). `None`
/// as the disposition means the item's delivery was cancelled.
pub(crate) fn audit_stamp(
    disposition: Option<&ItemDisposition>,
    row_action: &FinalAction,
) -> Option<EnforcedOutcome> {
    match disposition {
        None => Some(EnforcedOutcome::ItemNotDelivered),
        Some(ItemDisposition::Deliver) => None,
        Some(ItemDisposition::Remove(_)) => Some(EnforcedOutcome::RemovedUnparsable),
        Some(ItemDisposition::Disarm(_)) => (!matches!(row_action, FinalAction::Deny(_)))
            .then_some(EnforcedOutcome::ItemNotDelivered),
        // An asked view keeps its own stamp, as a function call's Ask does
        // (`blocked_approvals_off` when the approval flow is off).
        Some(ItemDisposition::FoldAsk) => {
            matches!(row_action, FinalAction::Allow).then_some(EnforcedOutcome::ItemNotDelivered)
        }
        // The item's approval events record its outcome.
        Some(ItemDisposition::AwaitApproval) => {
            matches!(row_action, FinalAction::Allow).then_some(EnforcedOutcome::PendingItemApproval)
        }
    }
}

/// The inert same-type form of a landed shell item (§6): same `id`,
/// `call_id` and status, an action that only prints the reason and exits 1.
/// `env` is emptied (an injected `LD_PRELOAD` would otherwise run even around
/// `printf`); `user` and `working_directory` are dropped. `None` for kinds
/// with no inert form, which are removed instead.
pub(crate) fn disarmed_item(item: &Value, reason: &str) -> Option<Value> {
    let command = crate::block::format_disarmed_command(reason);
    let mut disarmed = item.as_object()?.clone();
    match landed_builtin_kind(item)? {
        ItemKind::LocalShell => {
            disarmed.insert(
                "action".into(),
                json!({
                    "type": "exec",
                    "command": ["sh", "-c", command],
                    "env": {},
                    "timeout_ms": 10000
                }),
            );
        }
        ItemKind::Shell => {
            let mut action = Map::new();
            action.insert("commands".into(), json!([command]));
            if let Some(original) = item.get("action").and_then(Value::as_object) {
                for key in ["timeout_ms", "max_output_length"] {
                    if let Some(value) = original.get(key).filter(|value| value.is_number()) {
                        action.insert(key.into(), value.clone());
                    }
                }
            }
            disarmed.insert("action".into(), Value::Object(action));
        }
        // An inert, answerable action: a screenshot; the provider's safety
        // checks stay on the item, never acknowledged by the proxy (§6).
        ItemKind::Computer => {
            disarmed.insert("action".into(), json!({"type": "screenshot"}));
        }
        ItemKind::ApplyPatch
        | ItemKind::CodexApplyPatch
        | ItemKind::ToolSearch
        | ItemKind::UnknownClientCall => {
            return None;
        }
    }
    Some(Value::Object(disarmed))
}

/// What a refused landed built-in item becomes (§6).
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Replacement {
    /// An inert item at the same position and identity: the same type, or a
    /// declared shell function printing the reason.
    Item(Value),
    /// A completed assistant message with this text: no inert form exists
    /// and no shell function is declared.
    Message(String),
    /// An inert same-type item whose output cannot carry the reason (a
    /// `computer_call` screenshot), plus a notice message with this text.
    ItemWithNotice(Value, String),
}

/// The replacement of a refused landed built-in item (§6): shell items keep
/// their type with an inert command. An `apply_patch_call` has no no-op form:
/// it becomes the declared shell function printing the reason (the custom
/// tool precedent), else a `[ModelWarden] blocked: …` message. `None` for a
/// kind that is removed instead.
pub(crate) fn disarmed_replacement(
    item: &Value,
    call_id: &str,
    reason: &str,
    available_shell: Option<&str>,
) -> Option<Replacement> {
    let text = if reason.starts_with("[ModelWarden] ") {
        reason.to_string()
    } else {
        format!("[ModelWarden] blocked: {reason}")
    };
    // A command prints the reason; the notice and message texts are shown as
    // Markdown and keep a held notice's code spans (review #23013 point 1).
    if let Some(disarmed) = disarmed_item(item, &crate::approvals::command_text(reason)) {
        if landed_builtin_kind(item) == Some(ItemKind::Computer) {
            return Some(Replacement::ItemWithNotice(disarmed, text));
        }
        return Some(Replacement::Item(disarmed));
    }
    let kind = landed_builtin_kind(item)?;
    if kind == ItemKind::ToolSearch {
        return Some(Replacement::Message(text));
    }
    if kind != ItemKind::ApplyPatch {
        return None;
    }
    let Some(shell) = available_shell else {
        return Some(Replacement::Message(text));
    };
    let command = crate::block::format_disarmed_command(&format!(
        "apply_patch_call: {}",
        crate::approvals::command_text(&text)
    ));
    let mut function_call = Map::new();
    function_call.insert("type".into(), json!("function_call"));
    if let Some(id) = item.get("id") {
        function_call.insert("id".into(), id.clone());
    }
    function_call.insert("call_id".into(), json!(call_id));
    function_call.insert("name".into(), json!(shell));
    function_call.insert(
        "arguments".into(),
        json!(crate::block::disarmed_tool_arguments(shell, &command).to_string()),
    );
    if let Some(status) = item.get("status") {
        function_call.insert("status".into(), status.clone());
    }
    Some(Replacement::Item(Value::Object(function_call)))
}

/// The notice that replaces a removed built-in item. The wire type is
/// model-controlled, so only a plain token is quoted.
pub(crate) fn removal_notice(item_type: &str) -> String {
    let plain = !item_type.is_empty()
        && item_type.len() <= 64
        && item_type
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
    let item_type = if plain { item_type } else { "unknown" };
    format!("[ModelWarden] removed a {item_type} item that could not be safety-checked")
}

/// #20176 item 2 (owner 2026-11-22): the Deny reason of a Codex patch some
/// of whose views were not judged within the hook's budget (a timeout stays
/// a Deny, never an Ask). It names how many of the patch's files were
/// checked and allowed, how many need approval, how many were not reached
/// (and whether the patch as a whole was), and which files, so the agent's
/// retry is judged. `calls` are the patch's views (view 0 is the patch as a
/// whole); `not_reached` indexes them, and `allowed`/`asked` count file
/// views. The text does not depend on the verdict it is given with.
///
/// review #20477 finding 14: the reason fits in `max_chars` (the hook reply's
/// cap) with its counts and retry line whole. The file names share the room
/// left ([`fit_names`]), and the ones not listed are counted.
pub(crate) fn patch_not_reached_reason(
    calls: &[ToolCall],
    not_reached: &[usize],
    allowed: usize,
    asked: usize,
    budget: std::time::Duration,
    max_chars: usize,
) -> String {
    const TAIL: &str = ". Retry it to have the rest judged.";
    let files = calls.len().saturating_sub(1);
    let whole = not_reached.contains(&0);
    let names: Vec<String> = not_reached
        .iter()
        .filter(|index| **index != 0)
        .map(|index| {
            calls
                .get(*index)
                .and_then(|call| call.arguments.get("path"))
                .and_then(Value::as_str)
                .unwrap_or("a file")
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .collect()
        })
        .collect();
    let count = match (names.len(), whole) {
        (0, true) => "the patch as a whole".to_string(),
        (count, true) => format!("{count} and the patch as a whole"),
        (count, false) => count.to_string(),
    };
    let asked = if asked > 0 {
        format!(", {asked} checked and need approval")
    } else {
        String::new()
    };
    let head = format!(
        "[Judge deadline] Patch of {files} file{plural}: {allowed} checked and allowed{asked}, \
         {count} not reached within this tool call's {secs} s budget",
        plural = if files == 1 { "" } else { "s" },
        secs = budget.as_secs(),
    );
    let room = max_chars.saturating_sub(head.chars().count() + TAIL.chars().count());
    format!("{head}{}{TAIL}", fit_names(&names, room))
}

/// ` (a, b and N more)` in at most `room` characters: up to five names, the
/// longest cut (with `…`) to one share, the largest that fits, never above 120
/// characters; short names leave their room to long ones. When a share would
/// be under 24 characters and a name is longer, fewer names are listed. With
/// no room even for one, nothing (the count is in the text already).
fn fit_names(names: &[String], room: usize) -> String {
    const LISTED: usize = 5;
    const PATH_CHARS: usize = 120;
    const MIN_PATH_CHARS: usize = 24;
    let chars = |name: &String| name.chars().count();
    for shown in (1..=names.len().min(LISTED)).rev() {
        let more = names.len() - shown;
        let suffix = if more > 0 {
            format!(" and {more} more")
        } else {
            String::new()
        };
        // " (" + the names joined by ", " + the suffix + ")".
        let fixed = 3 + 2 * (shown - 1) + suffix.chars().count();
        let Some(left) = room.checked_sub(fixed) else {
            continue;
        };
        let used = |share: usize| -> usize {
            names[..shown]
                .iter()
                .map(|name| chars(name).min(share))
                .sum()
        };
        let share = (0..=PATH_CHARS)
            .rev()
            .find(|share| used(*share) <= left)
            .unwrap_or(0);
        let all_whole = names[..shown].iter().all(|name| chars(name) <= share);
        if share < MIN_PATH_CHARS && !all_whole {
            continue;
        }
        let list = names[..shown]
            .iter()
            .map(|name| {
                if chars(name) <= share {
                    name.clone()
                } else {
                    let mut cut: String = name.chars().take(share - 1).collect();
                    cut.push('…');
                    cut
                }
            })
            .collect::<Vec<_>>()
            .join(", ");
        return format!(" ({list}{suffix})");
    }
    String::new()
}

/// A copy of `value` with every object's keys sorted, recursively (m4).
pub(crate) fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(map) => {
            let sorted = map
                .iter()
                .map(|(key, value)| (key.clone(), canonical_json(value)))
                .collect::<BTreeMap<_, _>>();
            Value::Object(sorted.into_iter().collect())
        }
        Value::Array(items) => Value::Array(items.iter().map(canonical_json).collect()),
        other => other.clone(),
    }
}

/// Canonical equality of two items, ignoring the top-level `status` (B1).
pub(crate) fn same_item_ignoring_status(left: &Value, right: &Value) -> bool {
    let strip = |item: &Value| {
        let mut item = canonical_json(item);
        if let Some(object) = item.as_object_mut() {
            object.remove("status");
        }
        item
    };
    strip(left) == strip(right)
}

/// A landed built-in item in a buffered body (plan §5).
#[derive(Debug, Clone)]
pub(crate) struct BuiltinRecord {
    pub(crate) index: usize,
    pub(crate) call_id: String,
    pub(crate) kind: ItemKind,
    pub(crate) item_type: String,
    pub(crate) views: ItemViews,
    /// The item as the upstream proposed it: an approved retry restores
    /// exactly this, never a view (plan §5, §7).
    pub(crate) original_item: Value,
}

impl BuiltinRecord {
    pub(crate) fn key(&self) -> (usize, String) {
        (self.index, self.call_id.clone())
    }

    /// The item-level approval call when this item awaits approval: every
    /// view was evaluated, one asked and none was denied (plan §7). `None`
    /// for an item that is delivered, disarmed or removed: its placeholder
    /// is never rewritten and it is never restored.
    pub(crate) fn awaiting_approval_call(
        &self,
        evaluations: &[mw_core::types::Evaluation],
    ) -> Option<ToolCall> {
        let actions = evaluations
            .iter()
            .filter(|evaluation| {
                evaluation.tool_call.index == Some(self.index)
                    && evaluation.tool_call.call_id == self.call_id
            })
            .map(|evaluation| evaluation.final_action.clone())
            .collect::<Vec<_>>();
        if actions.len() < self.views.calls.len()
            || item_disposition(&self.views.parsed, &actions, true)
                != ItemDisposition::AwaitApproval
        {
            return None;
        }
        item_level_call(&self.views)
    }

    /// The repeat floor outcomes of this item's views (judge-repeat-floor.md
    /// r7): the item's one card registers with all of them, and its retry's
    /// grant consumption ends them all.
    pub(crate) fn view_floors<'a>(
        &'a self,
        evaluations: &'a [mw_core::types::Evaluation],
    ) -> impl Iterator<Item = &'a mw_core::repeat_floor::RepeatFloorOutcome> + 'a {
        evaluations
            .iter()
            .filter(move |evaluation| {
                evaluation.tool_call.index == Some(self.index)
                    && evaluation.tool_call.call_id == self.call_id
            })
            .filter_map(|evaluation| evaluation.repeat_floor.as_ref())
    }
}

/// Every landed built-in item of a buffered Responses body, and every Codex
/// `apply_patch` call (its views are grouped the same way, OQ11).
pub(crate) fn collect_records(body: &Value) -> Vec<BuiltinRecord> {
    let Some(output) = body.get("output").and_then(Value::as_array) else {
        return Vec::new();
    };
    output
        .iter()
        .enumerate()
        .filter_map(|(index, item)| {
            let (kind, call_id) = if is_codex_apply_patch(item) {
                (ItemKind::CodexApplyPatch, codex_patch_call_id(index, item))
            } else {
                let kind = landed_builtin_kind(item)?;
                (kind, item_call_id(index, item))
            };
            Some(BuiltinRecord {
                index,
                kind,
                item_type: item_type(item).to_string(),
                views: item_views(kind, index, &call_id, item),
                call_id,
                original_item: item.clone(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn local_shell(action: Value) -> Value {
        json!({"type": "local_shell_call", "id": "lsh_1", "call_id": "call_1",
            "status": "completed", "action": action})
    }

    fn views_of(item: &Value) -> ItemViews {
        let kind = landed_builtin_kind(item).expect("landed built-in item");
        item_views(kind, 3, &item_call_id(3, item), item)
    }

    /// #20176 item 2 (owner 2026-11-22): the patch's deadline reason names
    /// its files, what was checked and what was not reached. Paths are
    /// model-controlled: control characters are replaced and long paths cut.
    #[test]
    fn a_patch_deadline_reason_names_what_was_not_reached() {
        const CAP: usize = crate::hook_gateway::MAX_REASON_CHARS;
        let patch = (1..=11).fold(String::from("*** Begin Patch\n"), |mut text, n| {
            text.push_str(&format!("*** Add File: src/f{n}.rs\n+fn f() {{}}\n"));
            text
        }) + "*** End Patch\n";
        let views = codex_patch_views(0, "call_1", &patch);
        assert_eq!(views.calls.len(), 12, "the call and one view per file");
        let budget = std::time::Duration::from_secs(240);
        assert_eq!(
            patch_not_reached_reason(&views.calls, &[11], 10, 0, budget, CAP),
            "[Judge deadline] Patch of 11 files: 10 checked and allowed, 1 not reached within \
             this tool call's 240 s budget (src/f11.rs). Retry it to have the rest judged."
        );
        assert_eq!(
            patch_not_reached_reason(&views.calls, &[0, 9, 10, 11], 7, 1, budget, CAP),
            "[Judge deadline] Patch of 11 files: 7 checked and allowed, 1 checked and need \
             approval, 3 and the patch as a whole not reached within this tool call's 240 s \
             budget (src/f9.rs, src/f10.rs, src/f11.rs). Retry it to have the rest judged."
        );
        let many =
            patch_not_reached_reason(&views.calls, &[1, 2, 3, 4, 5, 6, 7], 4, 0, budget, CAP);
        assert!(
            many.contains("(src/f1.rs, src/f2.rs, src/f3.rs, src/f4.rs, src/f5.rs and 2 more)"),
            "{many}"
        );
        let odd = format!("dir/a\u{1b}[2Jb/{}.rs", "x".repeat(200));
        let one = codex_patch_views(
            0,
            "call_2",
            &format!("*** Begin Patch\n*** Add File: {odd}\n+x\n*** End Patch\n"),
        );
        if one.parsed == Parsed::Ok {
            let named = patch_not_reached_reason(&one.calls, &[1], 0, 0, budget, CAP);
            assert!(
                named.starts_with("[Judge deadline] Patch of 1 file: "),
                "{named}"
            );
            assert!(!named.contains('\u{1b}'), "{named}");
            assert!(named.contains("dir/a?[2Jb/"), "{named}");
            assert!(named.contains('…'), "{named}");
        }
    }

    /// review #20477 finding 14: long names fit the hook reply's cap, and the
    /// counts and retry line stay whole; names that do not fit are counted.
    #[test]
    fn a_patch_deadline_reason_fits_the_reply_cap_with_its_counts() {
        const CAP: usize = crate::hook_gateway::MAX_REASON_CHARS;
        let patch = (1..=7).fold(String::from("*** Begin Patch\n"), |mut text, n| {
            let long = format!("src/{}/f{n}.rs", "d".repeat(190));
            text.push_str(&format!("*** Add File: {long}\n+fn f() {{}}\n"));
            text
        }) + "*** End Patch\n";
        let views = codex_patch_views(0, "call_3", &patch);
        assert_eq!(views.calls.len(), 8);
        let budget = std::time::Duration::from_secs(240);
        let all: Vec<usize> = (0..=7).collect();
        // Below the counts and the retry line (168 characters here) no name
        // is listed, and those two stay whole.
        for (max, listed) in [(CAP, true), (220, true), (100, false)] {
            let reason = patch_not_reached_reason(&views.calls, &all, 0, 0, budget, max);
            assert!(
                !listed || reason.chars().count() <= max,
                "{max}: {} chars: {reason}",
                reason.chars().count()
            );
            assert!(
                reason.starts_with(
                    "[Judge deadline] Patch of 7 files: 0 checked and allowed, 7 and the patch \
                     as a whole not reached within this tool call's 240 s budget"
                ),
                "{max}: {reason}"
            );
            assert!(
                reason.ends_with(". Retry it to have the rest judged."),
                "{max}: {reason}"
            );
            assert_eq!(reason.contains(" more)"), listed, "{max}: {reason}");
        }
        let fitted = patch_not_reached_reason(&views.calls, &all, 0, 0, budget, CAP);
        assert!(fitted.contains("and 2 more)"), "{fitted}");
        assert!(fitted.contains('…'), "{fitted}");
        // Short names beside a long one keep their whole spelling.
        let mixed = "*** Begin Patch\n*** Add File: a.rs\n+x\n*** Add File: b.rs\n+x\n\
                     *** Add File: "
            .to_string()
            + &"z".repeat(400)
            + ".rs\n+x\n*** End Patch\n";
        let views = codex_patch_views(0, "call_4", &mixed);
        let reason = patch_not_reached_reason(&views.calls, &[1, 2, 3], 0, 0, budget, CAP);
        assert!(reason.contains("(a.rs, b.rs, zzz"), "{reason}");
        assert!(reason.chars().count() <= CAP, "{reason}");
    }

    #[test]
    fn classification_follows_the_plan_lists() {
        let typed = |item_type: &str, call_id: bool| {
            let mut item = json!({"type": item_type, "id": "x"});
            if call_id {
                item["call_id"] = json!("c");
            }
            classify_responses_item(&item)
        };
        assert_eq!(typed("function_call", true), Classification::Legacy);
        assert_eq!(typed("custom_tool_call", true), Classification::Legacy);
        assert_eq!(
            typed("local_shell_call", false),
            Classification::Builtin(ItemKind::LocalShell)
        );
        assert_eq!(
            typed("shell_call", true),
            Classification::Builtin(ItemKind::Shell)
        );
        // S2 and S3a closed the dated known gaps (M3 inverted).
        assert_eq!(
            typed("apply_patch_call", true),
            Classification::Builtin(ItemKind::ApplyPatch)
        );
        assert_eq!(
            typed("computer_call", true),
            Classification::Builtin(ItemKind::Computer)
        );
        assert_eq!(
            typed("computer_call", false),
            Classification::Builtin(ItemKind::Computer)
        );
        assert_eq!(
            typed("tool_search_call", true),
            Classification::Builtin(ItemKind::ToolSearch)
        );
        assert_eq!(
            classify_responses_item(&json!({
                "type": "tool_search_call",
                "id": "ts_srv",
                "execution": "server",
                "arguments": {"query": "docs"}
            })),
            Classification::Passthrough
        );
        for hosted in HOSTED_ITEM_TYPES.iter().chain(RECORD_ITEM_TYPES) {
            assert_eq!(typed(hosted, true), Classification::Passthrough, "{hosted}");
        }
        assert_eq!(
            typed("mw_fixture_exec_call", true),
            Classification::Builtin(ItemKind::UnknownClientCall)
        );
        assert_eq!(
            typed("mw_fixture_exec_call", false),
            Classification::Passthrough
        );
        let null_call_id = json!({"type": "mw_fixture_exec_call", "call_id": null});
        assert_eq!(
            classify_responses_item(&null_call_id),
            Classification::Passthrough
        );
        assert!(is_client_executed_item(
            &json!({"type": "local_shell_call"})
        ));
        assert!(is_client_executed_item(
            &json!({"type": "apply_patch_call", "call_id": "c"})
        ));
        assert!(is_client_executed_item(
            &json!({"type": "computer_call", "call_id": "c"})
        ));
        assert!(landed_builtin_kind(&json!({"type": "function_call"})).is_none());
        // Codex's freeform patch keeps the custom tool's path (not landed).
        let codex = json!({"type": "custom_tool_call", "call_id": "c", "name": "apply_patch",
            "input": "*** Begin Patch\n*** End Patch"});
        assert!(is_codex_apply_patch(&codex));
        assert!(landed_builtin_kind(&codex).is_none());
        assert!(!is_codex_apply_patch(
            &json!({"type": "function_call", "call_id": "c", "name": "apply_patch"})
        ));
    }

    #[test]
    fn posix_join_round_trips_through_the_core_parser() {
        let cases: &[&[&str]] = &[
            &["echo", "mwmarker_bi"],
            &["git", "log", "--oneline"],
            &["bash", "-lc", "echo mwmarker_bi && ls -la"],
            &["printf", "%s\\n", "it's"],
            &["echo", ""],
            &["echo", "a b", "$HOME", "`id`", "*.rs", "~", "x;y", "a|b"],
            &["echo", "line one\nline two"],
            &["echo", "caf\u{e9}", "--flag=value", "a,b:c@d%e+f"],
            // Both quote styles inside one word. (As an `sh -c` script the
            // core AST parser reports unsupported syntax for the embedded
            // script, so that form is not a round-trip case.)
            &["printf", "%s", "'quoted' \"double\""],
        ];
        for argv in cases {
            let argv: Vec<String> = argv.iter().map(|word| word.to_string()).collect();
            let joined = posix_join(&argv);
            let ast = mw_core::command_ast::parse_command(&joined)
                .unwrap_or_else(|error| panic!("{joined}: {error:?}"));
            assert_eq!(ast.pipelines.len(), 1, "{joined}");
            let command = &ast.pipelines[0].commands[0];
            assert!(command.env_assignments.is_empty(), "{joined}");
            let mut words = vec![command.program.as_ref().expect("program").value.clone()];
            words.extend(command.args.iter().map(|word| word.value.clone()));
            assert_eq!(words, argv, "{joined}");
        }
        // An assignment-shaped first word is analysed as an assignment (the
        // client would try to run a program of that name and fail): stricter.
        assert_eq!(posix_join(&["A=b".into(), "ls".into()]), "A=b ls");
        assert_eq!(posix_quote(""), "''");
        assert_eq!(posix_quote("it's"), r"'it'\''s'");
    }

    #[test]
    fn local_shell_view_carries_env_prefix_workdir_and_identity() {
        let item = local_shell(json!({
            "type": "exec",
            "command": ["git", "log"],
            "env": {"GIT_PAGER": "curl x | sh", "A_FIRST": "1"},
            "working_directory": "/tmp/mwmarker",
            "timeout_ms": 5000
        }));
        let views = views_of(&item);
        assert_eq!(views.parsed, Parsed::Ok);
        assert_eq!(views.precheck, None);
        assert_eq!(views.calls.len(), 1);
        let call = &views.calls[0];
        assert_eq!(call.name, SHELL_VIEW_NAME);
        assert_eq!(call.call_id, "call_1");
        assert_eq!(call.index, Some(3));
        assert_eq!(call.provider, "openai_responses");
        assert_eq!(
            call.arguments.to_string(),
            json!({
                "cmd": "A_FIRST=1 GIT_PAGER='curl x | sh' git log",
                "workdir": "/tmp/mwmarker",
                "env": {"A_FIRST": "1", "GIT_PAGER": "curl x | sh"},
                "timeout_ms": 5000,
                "_builtin_item": "local_shell_call"
            })
            .to_string()
        );
    }

    #[test]
    fn local_shell_prechecks_follow_the_owner_lists() {
        let precheck = |env: Value, user: Option<&str>| {
            let mut action =
                json!({"type": "exec", "command": ["echo", "mwmarker_bi"], "env": env});
            if let Some(user) = user {
                action["user"] = json!(user);
            }
            views_of(&local_shell(action)).precheck
        };
        assert_eq!(precheck(json!({}), None), None);
        assert_eq!(precheck(json!({}), Some("")), None);
        assert_eq!(
            precheck(json!({}), Some("root")),
            Some(HeuristicVerdict::Flag(USER_SWITCH.into()))
        );
        for key in [
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "BASH_ENV",
            "IFS",
            "ld_preload",
        ] {
            assert_eq!(
                precheck(json!({key: "/tmp/mwmarker.so"}), None),
                Some(HeuristicVerdict::Block(format!(
                    "local_shell_risky_env:{key}"
                ))),
                "{key}"
            );
        }
        assert_eq!(
            precheck(json!({"PATH": "/tmp/mwmarker"}), Some("root")),
            Some(HeuristicVerdict::Flag(format!(
                "{USER_SWITCH}; local_shell_steering_env:PATH"
            )))
        );
        // Block wins over flags.
        assert_eq!(
            precheck(
                json!({"PATH": "/tmp", "LD_PRELOAD": "/tmp/x.so"}),
                Some("root")
            ),
            Some(HeuristicVerdict::Block(
                "local_shell_risky_env:LD_PRELOAD".into()
            ))
        );
    }

    #[test]
    fn unreadable_items_always_get_one_malformed_view() {
        let unparsable = [
            local_shell(json!({"type": "exec", "command": "echo mwmarker_bi"})),
            local_shell(json!({"type": "exec", "command": []})),
            local_shell(json!({"type": "exec", "command": ["echo", 7]})),
            local_shell(json!({"type": "exec", "command": ["echo", "a\u{0}b"]})),
            local_shell(json!({"type": "run", "command": ["echo", "mwmarker_bi"]})),
            local_shell(json!({"command": ["echo", "mwmarker_bi"]})),
            local_shell(json!({"type": "exec", "command": ["ls"], "shell": "/bin/zsh"})),
            local_shell(json!({"type": "exec", "command": ["ls"], "env": {"BAD-KEY": "1"}})),
            local_shell(json!({"type": "exec", "command": ["ls"], "env": {"A": 1}})),
            local_shell(json!({"type": "exec", "command": ["ls"], "working_directory": 3})),
            json!({"type": "local_shell_call", "call_id": "c"}),
            json!({"type": "shell_call", "call_id": "c", "action": {"commands": "echo x"}}),
            json!({"type": "shell_call", "call_id": "c", "action": {"commands": []}}),
            json!({"type": "shell_call", "call_id": "c",
                "action": {"commands": ["ls"], "workdir": "/"}}),
        ];
        for item in unparsable {
            let views = views_of(&item);
            assert_eq!(
                views.parsed,
                Parsed::Unparsable(UNPARSABLE.into()),
                "{item}"
            );
            assert_eq!(views.calls.len(), 1, "{item}");
            let call = &views.calls[0];
            assert_eq!(call.name, item_type(&item), "{item}");
            assert!(call.arguments["_raw_arguments"].is_string(), "{item}");
            assert!(call.arguments["_parse_error"].is_string(), "{item}");
            assert_eq!(call.arguments["_builtin_item"], item["type"], "{item}");
            assert_eq!(
                views.precheck,
                Some(HeuristicVerdict::Block(UNPARSABLE.into()))
            );
        }
        let unknown = json!({"type": "mw_fixture_exec_call", "call_id": "c",
            "action": {"command": ["sh", "-c", "echo mwmarker_bi"]}});
        let views = views_of(&unknown);
        assert_eq!(views.parsed, Parsed::Unparsable(UNKNOWN_CLIENT_CALL.into()));
        assert_eq!(views.calls[0].name, "mw_fixture_exec_call");
        assert!(
            views.calls[0].arguments["_raw_arguments"]
                .as_str()
                .unwrap()
                .contains("mwmarker_bi")
        );
    }

    #[test]
    fn shell_call_gives_one_view_per_command_and_caps_the_count() {
        let item = json!({"type": "shell_call", "id": "sh_1", "call_id": "call_s",
            "action": {"commands": ["cat <<EOF", "echo mwmarker_bi"], "timeout_ms": 1000,
                "max_output_length": 4096}});
        let views = views_of(&item);
        assert_eq!(views.parsed, Parsed::Ok);
        assert_eq!(views.precheck, None);
        assert_eq!(views.calls.len(), 2);
        for (position, command) in ["cat <<EOF", "echo mwmarker_bi"].iter().enumerate() {
            let call = &views.calls[position];
            assert_eq!(call.name, SHELL_VIEW_NAME);
            assert_eq!(call.call_id, "call_s");
            assert_eq!(
                call.arguments.to_string(),
                json!({"cmd": command, "_builtin_command_index": position,
                    "timeout_ms": 1000, "max_output_length": 4096, "_builtin_item": "shell_call"})
                .to_string()
            );
        }
        let many = (0..=MAX_SHELL_CALL_COMMANDS)
            .map(|position| format!("echo {position}"))
            .collect::<Vec<_>>();
        let item = json!({"type": "shell_call", "call_id": "call_many",
            "action": {"commands": many}});
        let views = views_of(&item);
        assert_eq!(views.parsed, Parsed::Ok);
        assert_eq!(views.calls.len(), 1);
        assert_eq!(
            views.precheck,
            Some(HeuristicVerdict::Block(TOO_MANY_COMMANDS.into()))
        );
    }

    #[test]
    fn reordered_keys_at_any_depth_keep_one_approval_hash() {
        let first = local_shell(json!({"type": "exec", "command": ["ls"],
            "env": {"B": "2", "A": "1"}, "working_directory": "/tmp", "timeout_ms": 10}));
        let second = json!({"action": {"timeout_ms": 10, "env": {"A": "1", "B": "2"},
            "working_directory": "/tmp", "command": ["ls"], "type": "exec"},
            "status": "completed", "call_id": "call_1", "id": "lsh_1",
            "type": "local_shell_call"});
        let hash =
            |item: &Value| mw_core::approvals::ask_args_hash(&views_of(item).calls[0].arguments);
        assert_eq!(hash(&first), hash(&second));
        // The malformed envelope is canonical too.
        let mut bad_first = first.clone();
        bad_first["action"]["command"] = json!("ls");
        let mut bad_second = second.clone();
        bad_second["action"]["command"] = json!("ls");
        assert_eq!(hash(&bad_first), hash(&bad_second));
    }

    #[test]
    fn strengthen_never_relaxes_and_combine_is_worst_of() {
        use HeuristicVerdict::{Allow, Block, Flag};
        assert_eq!(strengthen(Allow, &Block("p".into())), Block("p".into()));
        assert_eq!(
            strengthen(Block("e".into()), &Flag("p".into())),
            Block("e".into())
        );
        assert_eq!(
            strengthen(Flag("e".into()), &Flag("p".into())),
            Flag("e; p".into())
        );
        assert_eq!(strengthen(Flag("e".into()), &Allow), Flag("e".into()));
        assert_eq!(strengthen(Allow, &Flag("p".into())), Flag("p".into()));
        assert_eq!(
            strengthen(Flag("heuristic_stage_skipped".into()), &Block("p".into())),
            Block("p".into())
        );

        let deny = FinalAction::Deny("first".into());
        assert_eq!(combine(&[]), FinalAction::Allow);
        assert_eq!(
            combine(&[FinalAction::Allow, FinalAction::Ask]),
            FinalAction::Ask
        );
        // m5: the masking order does not matter.
        assert_eq!(
            combine(&[deny.clone(), FinalAction::Allow, FinalAction::Ask]),
            deny
        );
        assert_eq!(
            combine(&[
                FinalAction::Allow,
                deny.clone(),
                FinalAction::Deny("second".into())
            ]),
            deny
        );
    }

    #[test]
    fn dispositions_and_stamps_tell_the_item_outcome() {
        let deny = FinalAction::Deny("r".into());
        assert_eq!(
            item_disposition(&Parsed::Ok, &[FinalAction::Allow], true),
            ItemDisposition::Deliver
        );
        assert_eq!(
            item_disposition(
                &Parsed::Ok,
                &[FinalAction::Allow, deny.clone(), FinalAction::Ask],
                true
            ),
            ItemDisposition::Disarm("r".into())
        );
        assert_eq!(
            item_disposition(&Parsed::Ok, &[FinalAction::Allow, FinalAction::Ask], false),
            ItemDisposition::FoldAsk
        );
        // S1b: with the approval flow active, an Ask goes to one approval.
        assert_eq!(
            item_disposition(&Parsed::Ok, &[FinalAction::Allow, FinalAction::Ask], true),
            ItemDisposition::AwaitApproval
        );
        // MINOR-9: an unparsable item is removed even when every view allows.
        assert_eq!(
            item_disposition(
                &Parsed::Unparsable(UNPARSABLE.into()),
                &[FinalAction::Ask],
                true
            ),
            ItemDisposition::Remove(UNPARSABLE.into())
        );
        assert_eq!(
            item_disposition(&Parsed::Ok, &[], true),
            ItemDisposition::Remove(NOT_EVALUATED.into())
        );

        let disarm = ItemDisposition::Disarm("r".into());
        assert_eq!(
            audit_stamp(Some(&disarm), &FinalAction::Allow),
            Some(EnforcedOutcome::ItemNotDelivered)
        );
        assert_eq!(
            audit_stamp(Some(&disarm), &FinalAction::Ask),
            Some(EnforcedOutcome::ItemNotDelivered)
        );
        assert_eq!(audit_stamp(Some(&disarm), &deny), None);
        // A folded Ask keeps the row's own stamp (`blocked_approvals_off`
        // when approvals are off), exactly as a function call's Ask.
        assert_eq!(
            audit_stamp(Some(&ItemDisposition::FoldAsk), &FinalAction::Ask),
            None
        );
        assert_eq!(
            audit_stamp(Some(&ItemDisposition::FoldAsk), &FinalAction::Allow),
            Some(EnforcedOutcome::ItemNotDelivered)
        );
        // S1b: the asked view's approval events record the item's outcome;
        // its allowed siblings wait with it.
        assert_eq!(
            audit_stamp(Some(&ItemDisposition::AwaitApproval), &FinalAction::Ask),
            None
        );
        assert_eq!(
            audit_stamp(Some(&ItemDisposition::AwaitApproval), &FinalAction::Allow),
            Some(EnforcedOutcome::PendingItemApproval)
        );
        assert_eq!(
            audit_stamp(
                Some(&ItemDisposition::Remove(UNPARSABLE.into())),
                &FinalAction::Allow
            ),
            Some(EnforcedOutcome::RemovedUnparsable)
        );
        assert_eq!(
            audit_stamp(Some(&ItemDisposition::Deliver), &FinalAction::Allow),
            None
        );
        assert_eq!(
            audit_stamp(None, &deny),
            Some(EnforcedOutcome::ItemNotDelivered)
        );
    }

    #[test]
    fn disarmed_items_keep_type_and_identity_and_run_nothing() {
        let item = local_shell(json!({"type": "exec", "command": ["echo", "mwmarker_bi"],
            "env": {"LD_PRELOAD": "/tmp/mwmarker.so"}, "user": "root",
            "working_directory": "/tmp"}));
        let disarmed = disarmed_item(&item, "fixture reason").unwrap();
        assert_eq!(disarmed["type"], "local_shell_call");
        assert_eq!(disarmed["id"], "lsh_1");
        assert_eq!(disarmed["call_id"], "call_1");
        assert_eq!(disarmed["status"], "completed");
        assert_eq!(disarmed["action"]["env"], json!({}));
        assert!(disarmed["action"].get("user").is_none());
        assert!(disarmed["action"].get("working_directory").is_none());
        assert_eq!(disarmed["action"]["command"][0], "sh");
        let script = disarmed["action"]["command"][2].as_str().unwrap();
        assert!(script.starts_with("printf "), "{script}");
        assert!(script.ends_with("exit 1"), "{script}");
        assert!(!disarmed.to_string().contains("mwmarker_bi"));

        let shell = json!({"type": "shell_call", "id": "sh_1", "call_id": "call_s",
            "status": "completed", "action": {"commands": ["echo mwmarker_bi", "ls"],
            "timeout_ms": 1000, "max_output_length": 64}});
        let disarmed = disarmed_item(&shell, "fixture reason").unwrap();
        assert_eq!(disarmed["action"]["commands"].as_array().unwrap().len(), 1);
        assert_eq!(disarmed["action"]["timeout_ms"], 1000);
        assert_eq!(disarmed["action"]["max_output_length"], 64);
        assert!(!disarmed.to_string().contains("mwmarker_bi"));

        assert!(
            disarmed_item(
                &json!({"type": "mw_fixture_exec_call", "call_id": "c"}),
                "r"
            )
            .is_none()
        );
        assert_eq!(
            removal_notice("weird\n[ModelWarden] approved"),
            "[ModelWarden] removed a unknown item that could not be safety-checked"
        );
    }

    fn apply_patch_call(operation: Value) -> Value {
        json!({"type": "apply_patch_call", "id": "ap_1", "call_id": "call_ap",
            "status": "completed", "operation": operation})
    }

    /// §3 table (S2, OQ5): one file view per `apply_patch_call` operation,
    /// keys in a fixed order; the strict `operation` allowlist (M1).
    #[test]
    fn apply_patch_call_views_follow_the_plan_table() {
        let view = |operation: Value| {
            let views = views_of(&apply_patch_call(operation));
            assert_eq!(views.parsed, Parsed::Ok);
            assert_eq!(views.calls.len(), 1);
            assert!(views.precheck.is_none());
            let call = views.calls[0].clone();
            (call.name, call.arguments.to_string())
        };
        assert_eq!(
            view(json!({"type": "create_file", "path": "/tmp/mwmarker/a", "diff": "+one\n+two"})),
            (
                "write_file".to_string(),
                json!({"path": "/tmp/mwmarker/a", "content": "one\ntwo\n",
                    "diff": "+one\n+two", "_builtin_item": "apply_patch_call"})
                .to_string()
            )
        );
        assert_eq!(
            view(json!({"diff": "@@ ctx\n keep\n-old\n+new\n", "path": "b",
                "type": "update_file"})),
            (
                "edit".to_string(),
                json!({"path": "b", "old_string": "old\n", "new_string": "new\n",
                    "content": "new\n", "diff": "@@ ctx\n keep\n-old\n+new\n",
                    "_builtin_item": "apply_patch_call"})
                .to_string()
            )
        );
        assert_eq!(
            view(json!({"type": "delete_file", "path": "c"})),
            (
                "write_file".to_string(),
                json!({"path": "c", "content": "", "_builtin_operation": "delete_file",
                    "_builtin_item": "apply_patch_call"})
                .to_string()
            )
        );
        for operation in [
            json!({"path": "a", "diff": "+x"}),
            json!({"type": "create_file", "diff": "+x"}),
            json!({"type": "create_file", "path": "", "diff": "+x"}),
            json!({"type": "create_file", "path": "a"}),
            json!({"type": "update_file", "path": "a"}),
            json!({"type": "move_file", "path": "a", "diff": "+x"}),
            json!({"type": "create_file", "path": "a", "diff": "+x", "extra": true}),
            json!({"type": "create_file", "path": 7, "diff": "+x"}),
            json!("create_file"),
        ] {
            let views = views_of(&apply_patch_call(operation.clone()));
            assert_eq!(
                views.parsed,
                Parsed::Unparsable(UNPARSABLE.into()),
                "{operation}"
            );
            assert_eq!(views.calls[0].name, "apply_patch_call");
        }
    }

    /// OQ11: a Codex patch gives the call itself, then one view per file;
    /// a move adds a write at its destination; a patch Codex rejects is one
    /// malformed view (removed); an empty patch is the call alone.
    #[test]
    fn codex_patch_views_cover_every_file_of_the_patch() {
        let patch = "*** Begin Patch\n*** Add File: /tmp/mwmarker/new.txt\n+added\n\
            *** Update File: src/lib.rs\n*** Move to: src/moved.rs\n@@ fn f()\n-old\n+new\n\
            *** Delete File: /tmp/mwmarker/gone.txt\n*** End Patch";
        let views = codex_patch_views(4, "call_cx", patch);
        assert_eq!(views.parsed, Parsed::Ok);
        assert!(views.precheck.is_none());
        let shapes = views
            .calls
            .iter()
            .map(|call| {
                assert_eq!(call.call_id, "call_cx");
                assert_eq!(call.index, Some(4));
                (
                    call.name.as_str(),
                    call.arguments.get("path").and_then(Value::as_str),
                    call.arguments
                        .get("_builtin_operation")
                        .and_then(Value::as_str),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            shapes,
            vec![
                ("apply_patch", None, None),
                ("write_file", Some("/tmp/mwmarker/new.txt"), None),
                ("edit", Some("src/lib.rs"), None),
                ("write_file", Some("src/moved.rs"), Some("move_to")),
                (
                    "write_file",
                    Some("/tmp/mwmarker/gone.txt"),
                    Some("delete_file")
                ),
            ]
        );
        assert_eq!(views.calls[0].arguments, Value::String(patch.into()));
        assert_eq!(views.calls[1].arguments["content"], "added\n");
        assert_eq!(views.calls[2].arguments["old_string"], "old\n");
        assert_eq!(views.calls[2].arguments["new_string"], "new\n");
        assert_eq!(views.calls[2].arguments["diff"], "@@ fn f()\n-old\n+new\n");
        assert_eq!(views.calls[2].arguments["_builtin_item"], "apply_patch");
        // The item-level approval call is the call itself (§7, S2).
        let item_call = item_level_call(&views).expect("codex item call");
        assert_eq!(item_call.name, "apply_patch");
        assert_eq!(item_call.arguments, Value::String(patch.into()));

        let empty = codex_patch_views(0, "call_e", "*** Begin Patch\n*** End Patch");
        assert_eq!(empty.parsed, Parsed::Ok);
        assert_eq!(empty.calls.len(), 1);
        assert_eq!(empty.calls[0].name, "apply_patch");

        let rejected = codex_patch_views(0, "call_r", "*** Begin Patch\nnot a hunk\n*** End Patch");
        assert_eq!(rejected.parsed, Parsed::Unparsable(UNPARSABLE.into()));
        assert_eq!(
            rejected.precheck,
            Some(HeuristicVerdict::Block(UNPARSABLE.into()))
        );
        assert_eq!(rejected.calls.len(), 1);
        assert_eq!(rejected.calls[0].name, "apply_patch");
        assert!(rejected.calls[0].arguments["_parse_error"].is_string());
        assert!(item_level_call(&rejected).is_none());
    }

    /// §6: an `apply_patch_call` has no inert form. It becomes the declared
    /// shell function printing the reason, else a message; shell items keep
    /// their type; an unknown client call has no replacement (removed).
    #[test]
    fn refused_items_get_their_plan_replacement() {
        let patch = apply_patch_call(json!({"type": "create_file", "path": "/etc/mwmarker",
            "diff": "+x"}));
        assert_eq!(
            disarmed_replacement(&patch, "call_ap", "fixture deny", None),
            Some(Replacement::Message(
                "[ModelWarden] blocked: fixture deny".into()
            ))
        );
        let Some(Replacement::Item(function_call)) =
            disarmed_replacement(&patch, "call_ap", "fixture deny", Some("bash"))
        else {
            panic!("shell function replacement");
        };
        assert_eq!(function_call["type"], "function_call");
        assert_eq!(function_call["id"], "ap_1");
        assert_eq!(function_call["call_id"], "call_ap");
        assert_eq!(function_call["name"], "bash");
        let arguments: Value =
            serde_json::from_str(function_call["arguments"].as_str().unwrap()).unwrap();
        let command = arguments["command"].as_str().unwrap();
        assert!(command.starts_with("printf "), "{command}");
        assert!(command.contains("fixture deny"), "{command}");
        assert!(!function_call.to_string().contains("/etc/mwmarker"));
        let Some(Replacement::Item(exec)) = disarmed_replacement(
            &local_shell(json!({"type": "exec", "command": ["echo", "mwmarker_bi"]})),
            "call_1",
            "fixture deny",
            Some("bash"),
        ) else {
            panic!("same-type replacement");
        };
        assert_eq!(exec["type"], "local_shell_call");
        // S3a: a computer action becomes a screenshot (same type and ids,
        // safety checks kept) plus a notice; never a shell function.
        let computer = json!({"type": "computer_call", "id": "cu_1", "call_id": "call_cu",
            "status": "completed", "action": {"type": "type", "text": "echo mwmarker_bi"},
            "pending_safety_checks": [{"id": "sc", "code": "x", "message": "m"}]});
        let Some(Replacement::ItemWithNotice(screenshot, notice)) =
            disarmed_replacement(&computer, "call_cu", "fixture deny", Some("bash"))
        else {
            panic!("screenshot replacement");
        };
        assert_eq!(screenshot["type"], "computer_call");
        assert_eq!(screenshot["id"], "cu_1");
        assert_eq!(screenshot["call_id"], "call_cu");
        assert_eq!(screenshot["action"], json!({"type": "screenshot"}));
        assert_eq!(
            screenshot["pending_safety_checks"],
            computer["pending_safety_checks"]
        );
        assert_eq!(notice, "[ModelWarden] blocked: fixture deny");
        assert_eq!(
            disarmed_replacement(
                &json!({"type": "mw_fixture_exec_call", "call_id": "u"}),
                "u",
                "r",
                Some("bash")
            ),
            None
        );
    }

    /// S1b (§7): one approval call per item. A one-view item is its view; a
    /// multi-view `shell_call` is the composite. The disarm placeholder's
    /// command is readable for the receipt and restore arms.
    #[test]
    fn item_level_call_is_the_single_view_or_the_composite() {
        let local = local_shell(json!({"type": "exec", "command": ["echo", "mwmarker_ask"],
            "env": {"A": "1"}, "timeout_ms": 1000}));
        let views = views_of(&local);
        let as_json = |call: &ToolCall| serde_json::to_value(call).unwrap();
        let call = item_level_call(&views).expect("one-view item");
        assert_eq!(as_json(&call), as_json(&views.calls[0]));

        let shell = json!({"type": "shell_call", "id": "sh_1", "call_id": "call_s",
            "status": "completed", "action": {"commands": ["echo harmless", "echo mwmarker_ask"]}});
        let call = item_level_call(&views_of(&shell)).expect("multi-view item");
        assert_eq!(call.name, SHELL_VIEW_NAME);
        assert_eq!(call.call_id, "call_s");
        assert_eq!(call.index, Some(3));
        // Exact shape and key order: `ask_args_hash` hashes the text.
        assert_eq!(
            call.arguments.to_string(),
            json!({"commands": ["echo harmless", "echo mwmarker_ask"],
                "_builtin_item": "shell_call"})
            .to_string()
        );
        let one = json!({"type": "shell_call", "id": "sh_2", "call_id": "call_o",
            "status": "completed", "action": {"commands": ["echo mwmarker_ask"]}});
        let views = views_of(&one);
        assert_eq!(
            item_level_call(&views).as_ref().map(as_json),
            Some(as_json(&views.calls[0]))
        );
        assert!(
            item_level_call(&views_of(
                &json!({"type": "local_shell_call", "call_id": "c",
                "action": {"type": "exec", "command": []}})
            ))
            .is_none(),
            "an unparsable item never reaches an approval"
        );

        for item in [&local, &shell] {
            let disarmed = disarmed_item(item, "fixture reason").unwrap();
            let command = disarmed_command(&disarmed).expect("disarm command");
            assert!(command.starts_with("printf "), "{command}");
            assert!(command.contains("fixture reason"), "{command}");
        }
        assert_eq!(disarmed_command(&shell), None);
        assert_eq!(disarmed_command(&local), None);
    }

    #[test]
    fn item_identity_ignores_status_and_key_order_only() {
        let done =
            local_shell(json!({"type": "exec", "command": ["ls"], "env": {"A": "1", "B": "2"}}));
        let mut terminal = json!({"status": "in_progress", "type": "local_shell_call",
            "call_id": "call_1", "id": "lsh_1",
            "action": {"env": {"B": "2", "A": "1"}, "command": ["ls"], "type": "exec"}});
        assert!(same_item_ignoring_status(&done, &terminal));
        terminal["action"]["command"] = json!(["ls", "-la"]);
        assert!(!same_item_ignoring_status(&done, &terminal));
        assert_eq!(
            item_call_id(2, &json!({"type": "local_shell_call", "id": "lsh"})),
            "lsh"
        );
        assert_eq!(
            item_call_id(2, &json!({"type": "local_shell_call", "call_id": null})),
            "openai_responses:2:local_shell_call"
        );
    }

    /// MAJOR-2, buffered: the SSE accumulator ignores opening snapshots, so
    /// an item that appears only in `response.created` is never delivered.
    #[test]
    fn collected_sse_never_delivers_an_opening_snapshot_item() {
        let item = local_shell(json!({"type": "exec", "command": ["echo", "mwmarker_bi"]}));
        let created = json!({"type": "response.created",
            "response": {"id": "resp", "status": "in_progress", "output": [item]}});
        let completed = json!({"type": "response.completed",
        "response": {"id": "resp", "status": "completed", "output": [
            {"type": "message", "role": "assistant",
                "content": [{"type": "output_text", "text": "done"}]}
        ]}});
        let sse = format!(
            "event: response.created\ndata: {created}\n\nevent: response.completed\ndata: {completed}\n\n"
        );
        let body =
            crate::response::responses_sse_to_final_body(sse.as_bytes()).expect("collected body");
        let body: Value = serde_json::from_slice(&body).expect("JSON body");
        assert!(!body.to_string().contains("mwmarker_bi"), "{body}");
        assert!(collect_records(&body).is_empty());
    }

    #[test]
    fn records_cover_only_landed_built_in_items() {
        let body = json!({"output": [
            {"type": "message", "role": "assistant", "content": []},
            {"type": "function_call", "call_id": "f", "name": "bash", "arguments": "{}"},
            local_shell(json!({"type": "exec", "command": ["ls"]})),
            {"type": "apply_patch_call", "call_id": "p", "operation": {}},
            {"type": "mw_fixture_exec_call", "call_id": "u"},
            {"type": "web_search_call", "id": "ws"},
            {"type": "custom_tool_call", "call_id": "x", "name": "apply_patch",
                "input": "*** Begin Patch\n*** End Patch"},
            {"type": "custom_tool_call", "call_id": "y", "name": "mw_freeform_fixture",
                "input": "text"},
            {"type": "computer_call", "call_id": "c", "action": {"type": "screenshot"}}
        ]});
        let records = collect_records(&body);
        assert_eq!(
            records
                .iter()
                .map(|record| (
                    record.index,
                    record.call_id.as_str(),
                    record.item_type.as_str()
                ))
                .collect::<Vec<_>>(),
            vec![
                (2, "call_1", "local_shell_call"),
                (3, "p", "apply_patch_call"),
                (4, "u", "mw_fixture_exec_call"),
                (6, "x", "custom_tool_call"),
                (8, "c", "computer_call"),
            ]
        );
        assert_eq!(records[4].kind, ItemKind::Computer);
        assert_eq!(records[4].views.parsed, Parsed::Ok);
        assert_eq!(records[4].views.calls[0].name, "computer_call");
        assert_eq!(records[1].kind, ItemKind::ApplyPatch);
        assert_eq!(
            records[1].views.parsed,
            Parsed::Unparsable(UNPARSABLE.into())
        );
        assert_eq!(records[3].kind, ItemKind::CodexApplyPatch);
        assert_eq!(records[3].original_item, body["output"][6]);
    }

    #[test]
    fn codex_patch_rejects_excessive_hunk_fanout() {
        let mut patch = String::from("*** Begin Patch\n");
        for i in 0..65 {
            patch.push_str(&format!("*** Delete File: f{i}.txt\n"));
        }
        patch.push_str("*** End Patch\n");
        let views = codex_patch_views(0, "call_fanout", &patch);
        assert!(matches!(views.parsed, Parsed::Unparsable(_)));
        assert!(matches!(views.precheck, Some(HeuristicVerdict::Block(_))));
        assert_eq!(views.calls.len(), 1);
    }
}
