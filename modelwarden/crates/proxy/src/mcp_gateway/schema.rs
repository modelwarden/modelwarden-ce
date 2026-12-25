//! 3-Provider strict tool-schema normalizer/validator (OpenAI Strict,
//! Gemini `functionDeclarations`, Claude `input_schema`), token-tax estimator,
//! and deterministic prefix-cache-safe lazy `search_tools` / `call_tool`
//! gateway surface (`#25` + `#13`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Reserved lazy-gateway discovery tool name.
pub const LAZY_SEARCH_TOOLS_NAME: &str = "search_tools";
/// Reserved lazy-gateway invocation wrapper tool name (unwrapped inside
/// `mcp_gateway` before ModelWarden policy evaluation).
pub const LAZY_CALL_TOOL_NAME: &str = "call_tool";

/// Maximum JSON Schema nesting depth walked by normalizer and validator.
const MAX_SCHEMA_DEPTH: usize = 64;
/// Hard node budget for schema normalization to prevent exponential `$ref` DAG OOM.
const MAX_NORMALIZED_SCHEMA_NODES: usize = 4_096;
/// Maximum results returned by a single `search_tools` query.
const MAX_SEARCH_TOOLS_LIMIT: usize = 50;
/// Default results returned by `search_tools` when `limit` is omitted/null.
const DEFAULT_SEARCH_TOOLS_LIMIT: usize = 10;
/// Compiled regex size cap for `search_tools` queries to prevent ReDoS.
const MAX_SEARCH_REGEX_SIZE_BYTES: usize = 256 * 1024;
/// Maximum `search_tools` query length in bytes.
const MAX_SEARCH_QUERY_BYTES: usize = 512;

/// Valid scalar JSON Schema types accepted across OpenAI Strict, Gemini
/// `functionDeclarations`, and Claude `input_schema`.
const VALID_SCALAR_TYPES: &[&str] = &[
    "object", "array", "string", "number", "integer", "boolean", "null",
];

/// Keywords rejected or unsupported across OpenAI Strict and/or Gemini
/// `functionDeclarations` that must be stripped/rewritten during normalization.
const UNSUPPORTED_KEYWORDS: &[&str] = &[
    "$schema",
    "$id",
    "$vocabulary",
    "$comment",
    "$anchor",
    "$dynamicRef",
    "$dynamicAnchor",
    "not",
    "if",
    "then",
    "else",
    "patternProperties",
    "dependentRequired",
    "dependentSchemas",
    "unevaluatedProperties",
    "unevaluatedItems",
    "propertyNames",
    "uniqueItems",
    "minProperties",
    "maxProperties",
];

fn default_strict_schema_normalize() -> bool {
    true
}

fn default_max_eager_schema_tokens() -> usize {
    4096
}

pub use mw_core::config::LazyToolsMode;

/// MCP schema normalization and lazy-tool gateway policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpSchemaGatewayPolicy {
    /// Auto-normalize every tool's `inputSchema` so it satisfies OpenAI
    /// `strict: true`, Gemini `functionDeclarations`, and Claude `input_schema`.
    /// Default `true`.
    #[serde(default = "default_strict_schema_normalize")]
    pub strict_schema_normalize: bool,
    /// Token-tax ceiling (`bytes / 4`) above which `LazyToolsMode::Auto`
    /// switches `tools/list` to the deterministic 2-tool lazy surface.
    /// Default `4096`.
    #[serde(default = "default_max_eager_schema_tokens")]
    pub max_eager_schema_tokens: usize,
    /// Lazy-tool exposure mode (`auto`, `eager`, `lazy`). Default `auto`.
    #[serde(default)]
    pub lazy_tools_mode: LazyToolsMode,
}

impl Default for McpSchemaGatewayPolicy {
    fn default() -> Self {
        Self {
            strict_schema_normalize: default_strict_schema_normalize(),
            max_eager_schema_tokens: default_max_eager_schema_tokens(),
            lazy_tools_mode: LazyToolsMode::Auto,
        }
    }
}

impl McpSchemaGatewayPolicy {
    /// Construct a gateway schema policy directly from [`mw_core::config::McpGatewayConfig`].
    pub fn from_gateway_config(cfg: &mw_core::config::McpGatewayConfig) -> Self {
        Self {
            strict_schema_normalize: cfg.strict_schema_normalize,
            max_eager_schema_tokens: cfg.max_eager_schema_tokens.max(1),
            lazy_tools_mode: cfg.lazy_tools_mode,
        }
    }

    /// Returns `true` when all fields equal [`McpSchemaGatewayPolicy::default`].
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// Validate policy bounds for coordinator/config integration.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        if self.max_eager_schema_tokens == 0 {
            errors.push("mcp_gateway.max_eager_schema_tokens must be >= 1".to_string());
        }
        errors
    }
}

/// Approximate token footprint (`bytes / 4`) of an MCP `tools/list` tool slice.
pub fn estimate_tools_schema_tokens(tools: &[Value]) -> usize {
    serde_json::to_vec(tools).map_or(0, |bytes| bytes.len() / 4)
}

/// Determine whether the given projected tool catalog should be exposed via the
/// fixed 2-tool lazy surface (`search_tools` + `call_tool`).
pub fn should_use_lazy_surface(tools: &[Value], policy: &McpSchemaGatewayPolicy) -> bool {
    match policy.lazy_tools_mode {
        LazyToolsMode::Eager => false,
        LazyToolsMode::Lazy => true,
        LazyToolsMode::Auto => {
            !tools.is_empty()
                && estimate_tools_schema_tokens(tools) > policy.max_eager_schema_tokens
        }
    }
}

/// Deterministic, prefix-cache-safe 2-tool surface exposed when lazy mode is
/// active. Both schemas pass [`validate_three_provider_schema`] raw and
/// normalized with 0 errors.
pub fn lazy_gateway_tools() -> Vec<Value> {
    vec![
        json!({
            "name": LAZY_SEARCH_TOOLS_NAME,
            "description": "Search this MCP server's cached normalized tool catalog by keyword or regex without mutating tools/list. Returns matching tool names, descriptions, and normalized input schemas.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "anyOf": [
                            {"type": "integer", "minimum": 1, "maximum": MAX_SEARCH_TOOLS_LIMIT},
                            {"type": "null"}
                        ],
                        "description": "Maximum number of matching tools to return (default 10, max 50)."
                    },
                    "query": {
                        "type": "string",
                        "description": "Case-insensitive keyword or regex pattern matched against tool name, description, and parameter names. Pass empty string to browse."
                    }
                },
                "required": ["limit", "query"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": LAZY_CALL_TOOL_NAME,
            "description": "Invoke a downstream MCP tool discovered via search_tools by exact name and arguments. ModelWarden unwraps and evaluates the real downstream tool name and arguments through full safety policies.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "arguments": {
                        "anyOf": [
                            {"type": "object", "properties": {}, "required": [], "additionalProperties": false},
                            {"type": "string"},
                            {"type": "null"}
                        ],
                        "description": "Arguments for the downstream tool as a JSON object or JSON-encoded object string (null for empty object)."
                    },
                    "name": {
                        "type": "string",
                        "minLength": 1,
                        "description": "Exact downstream MCP tool name discovered via search_tools."
                    }
                },
                "required": ["arguments", "name"],
                "additionalProperties": false
            }
        }),
    ]
}

/// Query a cached normalized tool catalog by keyword or regex without mutating
/// `tools/list`. Falls back to case-insensitive substring matching if `query`
/// is not a valid regex (still bounding regex compilation to prevent ReDoS).
pub fn search_catalog_tools(
    catalog: &[Value],
    query: &str,
    limit: usize,
) -> Result<Vec<Value>, String> {
    if query.len() > MAX_SEARCH_QUERY_BYTES {
        return Err(format!(
            "search_tools query exceeds maximum length of {MAX_SEARCH_QUERY_BYTES} bytes"
        ));
    }
    let effective_limit = if limit == 0 {
        DEFAULT_SEARCH_TOOLS_LIMIT
    } else {
        limit.min(MAX_SEARCH_TOOLS_LIMIT)
    };
    let trimmed = query.trim();
    if trimmed.is_empty() {
        return Ok(catalog.iter().take(effective_limit).cloned().collect());
    }

    let compiled_regex = RegexBuilder::new(trimmed)
        .case_insensitive(true)
        .size_limit(MAX_SEARCH_REGEX_SIZE_BYTES)
        .build()
        .ok();
    let lower_query = trimmed.to_ascii_lowercase();

    let mut matches = Vec::new();
    for tool in catalog {
        let name = tool.get("name").and_then(Value::as_str).unwrap_or_default();
        let desc = tool
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let prop_names: Vec<&str> = tool
            .pointer("/inputSchema/properties")
            .and_then(Value::as_object)
            .map(|props| props.keys().map(String::as_str).collect())
            .unwrap_or_default();

        let matched = if let Some(re) = &compiled_regex {
            re.is_match(name)
                || re.is_match(desc)
                || prop_names.iter().any(|prop| re.is_match(prop))
        } else {
            name.to_ascii_lowercase().contains(&lower_query)
                || desc.to_ascii_lowercase().contains(&lower_query)
                || prop_names
                    .iter()
                    .any(|prop| prop.to_ascii_lowercase().contains(&lower_query))
        };

        if matched {
            matches.push(tool.clone());
            if matches.len() >= effective_limit {
                break;
            }
        }
    }
    Ok(matches)
}

/// Extract `query` and `limit` from `search_tools` `params.arguments`.
pub fn parse_search_tools_args(params: &Value) -> Result<(String, usize), String> {
    let args = params
        .get("arguments")
        .and_then(Value::as_object)
        .ok_or_else(|| "search_tools requires an 'arguments' object".to_string())?;
    let query = match args.get("query") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(_) => return Err("search_tools 'query' must be a string".to_string()),
    };
    let limit = match args.get("limit") {
        None | Some(Value::Null) => DEFAULT_SEARCH_TOOLS_LIMIT,
        Some(Value::Number(num)) => num
            .as_u64()
            .and_then(|v| usize::try_from(v).ok())
            .filter(|&v| v >= 1)
            .ok_or_else(|| "search_tools 'limit' must be a positive integer".to_string())?,
        Some(_) => return Err("search_tools 'limit' must be an integer or null".to_string()),
    };
    Ok((query, limit.min(MAX_SEARCH_TOOLS_LIMIT)))
}

/// Unwrap a lazy `call_tool` invocation (`params.arguments = {name, arguments}`)
/// into `(real_downstream_tool_name, real_downstream_params)` so the real tool
/// name and arguments flow through ModelWarden heuristics, Judge, standing
/// grants, DLP, schema pinning, and audit.
pub fn unwrap_lazy_call_tool(params: &Value) -> Result<(String, Value), String> {
    let outer_args = params
        .get("arguments")
        .and_then(Value::as_object)
        .ok_or_else(|| "call_tool requires an 'arguments' object with 'name'".to_string())?;
    let target_name = outer_args
        .get("name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .ok_or_else(|| "call_tool requires a non-empty string 'name'".to_string())?;
    if target_name == LAZY_CALL_TOOL_NAME || target_name == LAZY_SEARCH_TOOLS_NAME {
        return Err(format!(
            "call_tool cannot recursively invoke lazy gateway meta-tool '{target_name}'"
        ));
    }
    let target_args = match outer_args.get("arguments") {
        None | Some(Value::Null) => json!({}),
        Some(Value::Object(map)) => Value::Object(map.clone()),
        Some(Value::String(encoded)) => {
            let trimmed = encoded.trim();
            if trimmed.is_empty() {
                json!({})
            } else {
                let parsed: Value = serde_json::from_str(trimmed).map_err(|err| {
                    format!("call_tool 'arguments' JSON string could not be parsed: {err}")
                })?;
                if !parsed.is_object() {
                    return Err(
                        "call_tool 'arguments' JSON string must decode to a JSON object"
                            .to_string(),
                    );
                }
                parsed
            }
        }
        Some(_) => {
            return Err(
                "call_tool 'arguments' must be a JSON object, JSON object string, or null"
                    .to_string(),
            );
        }
    };
    let unwrapped_params = json!({
        "name": target_name,
        "arguments": target_args,
    });
    Ok((target_name.to_string(), unwrapped_params))
}

/// Normalize an MCP tool object's `inputSchema` field in place.
pub fn normalize_mcp_tool(tool: &mut Value) {
    let Some(obj) = tool.as_object_mut() else {
        return;
    };
    let normalized = match obj.get("inputSchema") {
        Some(existing) => normalize_tool_input_schema(existing),
        None => normalize_tool_input_schema(&Value::Null),
    };
    obj.insert("inputSchema".to_string(), normalized);
}

/// Auto-normalize an arbitrary MCP `inputSchema` so it simultaneously satisfies:
/// - OpenAI `strict: true` (root `"type": "object"`, `"properties"` object,
///   `"additionalProperties": false` on every object node, every property
///   listed in `"required"`, optional fields lifted cleanly to nullable via
///   `anyOf: [T, {"type": "null"}]`, no root `oneOf`/`anyOf`/`allOf`),
/// - Gemini `functionDeclarations` (scalar `"type"` strings only, no empty
///   `enum`, valid array `"items"`, inlined local `$ref`, no `const`/`$schema`),
/// - Claude `input_schema` (clean JSON Schema draft 2020-12 root object).
pub fn normalize_tool_input_schema(schema: &Value) -> Value {
    let defs = collect_local_defs(schema);
    let mut visited_refs = HashSet::new();
    let mut remaining_nodes = MAX_NORMALIZED_SCHEMA_NODES;
    let mut memo = HashMap::new();
    normalize_node(
        schema,
        true,
        0,
        &defs,
        &mut visited_refs,
        &mut remaining_nodes,
        &mut memo,
    )
}

fn schema_tree_stats(value: &Value) -> (usize, usize) {
    match value {
        Value::Array(items) => {
            let mut nodes = 1usize;
            let mut max_child_depth = 0usize;
            for item in items {
                let (n, d) = schema_tree_stats(item);
                nodes = nodes.saturating_add(n);
                max_child_depth = max_child_depth.max(d);
            }
            (nodes, 1 + max_child_depth)
        }
        Value::Object(map) => {
            let mut nodes = 1usize;
            let mut max_child_depth = 0usize;
            for val in map.values() {
                let (n, d) = schema_tree_stats(val);
                nodes = nodes.saturating_add(n);
                max_child_depth = max_child_depth.max(d);
            }
            (nodes, 1 + max_child_depth)
        }
        _ => (1, 0),
    }
}

fn collect_local_defs(schema: &Value) -> BTreeMap<String, Value> {
    let mut defs = BTreeMap::new();
    let Some(obj) = schema.as_object() else {
        return defs;
    };
    for container in ["$defs", "definitions"] {
        if let Some(Value::Object(map)) = obj.get(container) {
            for (name, def_schema) in map {
                defs.insert(format!("#/{container}/{name}"), def_schema.clone());
            }
        }
    }
    defs
}

fn empty_strict_object() -> Value {
    json!({
        "type": "object",
        "properties": {},
        "required": [],
        "additionalProperties": false
    })
}

fn normalize_node(
    raw: &Value,
    is_root: bool,
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) -> Value {
    if *remaining_nodes == 0 {
        return if is_root {
            empty_strict_object()
        } else {
            json!({"type": "string"})
        };
    }
    *remaining_nodes -= 1;

    if depth >= MAX_SCHEMA_DEPTH {
        if is_root {
            return empty_strict_object();
        }
        // Preserve already-clean scalar leaf types (such as `{"type": "null"}`
        // inside an `anyOf` at the depth boundary) so normalization remains
        // strictly idempotent at MAX_SCHEMA_DEPTH.
        if let Some(t) = raw.get("type").and_then(Value::as_str)
            && matches!(t, "string" | "number" | "integer" | "boolean" | "null")
        {
            return json!({"type": t});
        }
        return json!({"type": "string"});
    }

    let Some(raw_obj) = raw.as_object() else {
        return if is_root {
            empty_strict_object()
        } else {
            json!({"type": "string"})
        };
    };

    // Resolve local `$ref` pointers (with cycle detection & bounded memoization)
    // so Gemini & OpenAI receive self-contained strict schemas without `$defs`.
    if let Some(ref_str) = raw_obj.get("$ref").and_then(Value::as_str) {
        if let Some(target) = defs.get(ref_str) {
            let has_desc_override = raw_obj.contains_key("description")
                && !target
                    .as_object()
                    .is_some_and(|t| t.contains_key("description"));
            let cache_key = (ref_str.to_string(), is_root);
            if !has_desc_override
                && !visited_refs.contains(ref_str)
                && let Some(cached) = memo.get(&cache_key)
            {
                let (cached_nodes, cached_depth) = schema_tree_stats(cached);
                if depth + cached_depth <= MAX_SCHEMA_DEPTH {
                    if cached_nodes <= *remaining_nodes {
                        *remaining_nodes -= cached_nodes;
                        return cached.clone();
                    }
                    *remaining_nodes = 0;
                    return if is_root {
                        empty_strict_object()
                    } else {
                        json!({"type": "string"})
                    };
                }
            }
            if visited_refs.insert(ref_str.to_string()) {
                let mut merged = target.clone();
                if has_desc_override
                    && let Some(target_obj) = merged.as_object_mut()
                    && let Some(desc) = raw_obj.get("description")
                {
                    target_obj.insert("description".to_string(), desc.clone());
                }
                let resolved = normalize_node(
                    &merged,
                    is_root,
                    depth + 1,
                    defs,
                    visited_refs,
                    remaining_nodes,
                    memo,
                );
                visited_refs.remove(ref_str);
                if !has_desc_override
                    && visited_refs.is_empty()
                    && *remaining_nodes > 0
                    && depth + 1 < MAX_SCHEMA_DEPTH
                {
                    memo.insert(cache_key, resolved.clone());
                }
                return resolved;
            }
        }
        return empty_strict_object();
    }

    let mut obj = raw_obj.clone();
    obj.remove("$defs");
    obj.remove("definitions");
    obj.remove("$ref");
    for unsupported in UNSUPPORTED_KEYWORDS {
        obj.remove(*unsupported);
    }

    // Normalize ECMA-262 `\0` regex escape in `pattern`.
    if let Some(Value::String(pattern)) = obj.get_mut("pattern")
        && let Cow::Owned(fixed) = normalize_regex_nul_escape(pattern)
    {
        *pattern = fixed;
    }

    // Convert JSON Schema `const` to single-element `enum` (Gemini-safe).
    if let Some(const_val) = obj.remove("const")
        && !obj.contains_key("enum")
    {
        obj.insert("enum".to_string(), Value::Array(vec![const_val]));
    }

    // Root-level schema MUST be a flat object (OpenAI Strict + Claude forbid
    // root `oneOf`/`anyOf`/`allOf`). Merge object branches into root properties.
    if is_root {
        return normalize_root_object(obj, depth, defs, visited_refs, remaining_nodes, memo);
    }

    // Convert `oneOf` -> `anyOf` (OpenAI Strict supports `anyOf`, not `oneOf`).
    if let Some(one_of) = obj.remove("oneOf")
        && !obj.contains_key("anyOf")
    {
        obj.insert("anyOf".to_string(), one_of);
    }

    // Flatten `allOf` on non-root nodes: if all branches are object-like, merge
    // them; otherwise keep the first branch's normalized shape.
    if let Some(all_of) = obj.remove("allOf").and_then(|v| v.as_array().cloned()) {
        merge_all_of_into_object(
            &mut obj,
            &all_of,
            depth,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        );
    }

    // Handle multi-type JSON Schema arrays like `"type": ["string", "null"]` or
    // `"type": ["string", "integer"]` -> Gemini-safe & OpenAI-Strict-safe `anyOf`.
    if let Some(Value::Array(type_arr)) = obj.get("type").cloned() {
        obj.remove("type");
        let valid_types: Vec<String> = type_arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .filter(|t| VALID_SCALAR_TYPES.contains(&t.as_str()))
            .collect();
        let mut deduped = Vec::new();
        for t in valid_types {
            if !deduped.contains(&t) {
                deduped.push(t);
            }
        }
        if deduped.is_empty() {
            obj.insert("type".to_string(), Value::String("string".to_string()));
        } else if deduped.len() == 1 {
            obj.insert("type".to_string(), Value::String(deduped.remove(0)));
        } else {
            return expand_multi_type_to_any_of(
                obj,
                deduped,
                depth,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            );
        }
    }

    // Handle explicit `anyOf` (normalizing each branch and flattening nested
    // `anyOf`s).
    if let Some(any_of_val) = obj.remove("anyOf")
        && let Some(branches) = any_of_val.as_array()
    {
        let mut normalized_branches = Vec::new();
        for branch in branches {
            let norm = normalize_node(
                branch,
                false,
                depth + 1,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            );
            if let Some(inner_any) = norm.get("anyOf").and_then(Value::as_array) {
                for nested in inner_any {
                    push_unique_branch(&mut normalized_branches, nested.clone());
                }
            } else {
                push_unique_branch(&mut normalized_branches, norm);
            }
        }
        if !normalized_branches.is_empty() {
            if normalized_branches.len() == 1 {
                let mut single = normalized_branches.remove(0);
                copy_metadata_if_absent(&obj, &mut single);
                return single;
            }
            let mut out = Map::new();
            out.insert("anyOf".to_string(), Value::Array(normalized_branches));
            copy_metadata_to_map(&obj, &mut out);
            return Value::Object(out);
        }
    }

    // Validate/repair `enum` before finalizing scalar type.
    let mut enum_has_null = false;
    if let Some(enum_val) = obj.get("enum").cloned() {
        match enum_val {
            Value::Array(items) if !items.is_empty() => {
                let mut non_null = Vec::new();
                for item in items {
                    if item.is_null() {
                        enum_has_null = true;
                    } else if !non_null.contains(&item) {
                        non_null.push(item);
                    }
                }
                if non_null.is_empty() {
                    obj.remove("enum");
                    obj.insert("type".to_string(), Value::String("null".to_string()));
                    enum_has_null = false;
                } else {
                    if !obj.contains_key("type")
                        && let Some(inferred) = infer_enum_type(&non_null)
                    {
                        obj.insert("type".to_string(), Value::String(inferred.to_string()));
                    }
                    obj.insert("enum".to_string(), Value::Array(non_null));
                }
            }
            _ => {
                // Gemini rejects empty or non-array `enum`.
                obj.remove("enum");
            }
        }
    }

    // Determine/repair scalar `type`.
    let resolved_type = match obj.get("type").and_then(Value::as_str) {
        Some(t) if VALID_SCALAR_TYPES.contains(&t) => t.to_string(),
        _ => {
            if obj.contains_key("properties") || obj.contains_key("required") {
                "object".to_string()
            } else if obj.contains_key("items") || obj.contains_key("prefixItems") {
                "array".to_string()
            } else {
                "string".to_string()
            }
        }
    };
    obj.insert("type".to_string(), Value::String(resolved_type.clone()));

    let mut normalized = match resolved_type.as_str() {
        "object" => normalize_object_body(obj, depth, defs, visited_refs, remaining_nodes, memo),
        "array" => normalize_array_body(obj, depth, defs, visited_refs, remaining_nodes, memo),
        _ => {
            // Non-object / non-array scalars should not carry object/array-only keys.
            obj.remove("properties");
            obj.remove("required");
            obj.remove("additionalProperties");
            obj.remove("items");
            obj.remove("prefixItems");
            Value::Object(sort_map_keys(obj))
        }
    };

    if enum_has_null {
        normalized = make_nullable(normalized);
    }
    normalized
}

fn normalize_root_object(
    mut obj: Map<String, Value>,
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) -> Value {
    if let Some(all_of) = obj.remove("allOf").and_then(|v| v.as_array().cloned()) {
        merge_all_of_into_object(
            &mut obj,
            &all_of,
            depth,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        );
    }
    for union_key in ["oneOf", "anyOf"] {
        if let Some(branches) = obj.remove(union_key).and_then(|v| v.as_array().cloned()) {
            merge_union_into_root_object(
                &mut obj,
                &branches,
                depth,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            );
        }
    }
    obj.insert("type".to_string(), Value::String("object".to_string()));
    normalize_object_body(obj, depth, defs, visited_refs, remaining_nodes, memo)
}

fn merge_all_of_into_object(
    target: &mut Map<String, Value>,
    branches: &[Value],
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) {
    let mut props = target
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut required: BTreeSet<String> = target
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut merged_any_object = false;

    for branch in branches {
        let norm = normalize_node(
            branch,
            false,
            depth + 1,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        );
        if let Some(b_obj) = norm.as_object() {
            if let Some(b_props) = b_obj.get("properties").and_then(Value::as_object) {
                merged_any_object = true;
                for (k, v) in b_props {
                    props.insert(k.clone(), v.clone());
                }
            }
            if let Some(b_req) = b_obj.get("required").and_then(Value::as_array) {
                for r in b_req.iter().filter_map(Value::as_str) {
                    required.insert(r.to_string());
                }
            }
            if !merged_any_object
                && !target.contains_key("type")
                && let Some(t) = b_obj.get("type")
            {
                target.insert("type".to_string(), t.clone());
            }
        }
    }
    if merged_any_object {
        target.insert("type".to_string(), Value::String("object".to_string()));
        target.insert("properties".to_string(), Value::Object(props));
        target.insert(
            "required".to_string(),
            Value::Array(required.into_iter().map(Value::String).collect()),
        );
    }
}

fn merge_union_into_root_object(
    target: &mut Map<String, Value>,
    branches: &[Value],
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) {
    let mut props = target
        .get("properties")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let existing_req: BTreeSet<String> = target
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let mut branch_required_sets: Vec<BTreeSet<String>> = Vec::new();
    for branch in branches {
        let norm = normalize_node(
            branch,
            false,
            depth + 1,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        );
        let Some(b_obj) = norm.as_object() else {
            continue;
        };
        if let Some(b_props) = b_obj.get("properties").and_then(Value::as_object) {
            for (k, v) in b_props {
                props.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
        let b_req: BTreeSet<String> = b_obj
            .get("required")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        branch_required_sets.push(b_req);
    }

    let mut intersection: BTreeSet<String> = existing_req;
    if let Some(first) = branch_required_sets.first() {
        for key in first {
            if branch_required_sets.iter().all(|set| set.contains(key)) {
                intersection.insert(key.clone());
            }
        }
    }

    target.insert("properties".to_string(), Value::Object(props));
    target.insert(
        "required".to_string(),
        Value::Array(intersection.into_iter().map(Value::String).collect()),
    );
}

fn normalize_object_body(
    mut obj: Map<String, Value>,
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) -> Value {
    let raw_props = match obj.remove("properties") {
        Some(Value::Object(map)) => map,
        _ => Map::new(),
    };
    let orig_required: BTreeSet<String> = obj
        .remove("required")
        .and_then(|v| v.as_array().cloned())
        .map(|arr| {
            arr.into_iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();

    // Remove array-only keys if present on an object.
    obj.remove("items");
    obj.remove("prefixItems");
    // OpenAI Strict requires `additionalProperties: false`.
    obj.insert("additionalProperties".to_string(), Value::Bool(false));

    let mut sorted_props: BTreeMap<String, Value> = BTreeMap::new();
    for (prop_name, prop_schema) in raw_props {
        let normalized_prop = if depth + 1 >= MAX_SCHEMA_DEPTH {
            // At the maximum nesting boundary only scalar leaves can fit
            // without exceeding MAX_SCHEMA_DEPTH on validation.
            normalize_node(
                &prop_schema,
                false,
                MAX_SCHEMA_DEPTH,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            )
        } else if !orig_required.contains(&prop_name) {
            // Wrapping an optional field in `anyOf: [T, {"type": "null"}]`
            // consumes one extra nesting level, so reserve `depth + 2` for `T`.
            let inner = normalize_node(
                &prop_schema,
                false,
                depth + 2,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            );
            make_nullable(inner)
        } else {
            normalize_node(
                &prop_schema,
                false,
                depth + 1,
                defs,
                visited_refs,
                remaining_nodes,
                memo,
            )
        };
        sorted_props.insert(prop_name, normalized_prop);
    }

    let all_required: Vec<Value> = sorted_props.keys().cloned().map(Value::String).collect();
    let props_map: Map<String, Value> = sorted_props.into_iter().collect();

    obj.insert("type".to_string(), Value::String("object".to_string()));
    obj.insert("properties".to_string(), Value::Object(props_map));
    obj.insert("required".to_string(), Value::Array(all_required));

    Value::Object(sort_map_keys(obj))
}

fn normalize_array_body(
    mut obj: Map<String, Value>,
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) -> Value {
    obj.remove("properties");
    obj.remove("required");
    obj.remove("additionalProperties");

    let raw_items = obj.remove("items").or_else(|| obj.remove("prefixItems"));
    obj.remove("prefixItems");

    let normalized_items = match raw_items {
        Some(Value::Object(_)) => normalize_node(
            raw_items.as_ref().unwrap(),
            false,
            depth + 1,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        ),
        Some(Value::Array(tuple_items)) if !tuple_items.is_empty() => {
            let mut branches = Vec::new();
            for item in &tuple_items {
                push_unique_branch(
                    &mut branches,
                    normalize_node(
                        item,
                        false,
                        depth + 1,
                        defs,
                        visited_refs,
                        remaining_nodes,
                        memo,
                    ),
                );
            }
            if branches.len() == 1 {
                branches.remove(0)
            } else {
                json!({ "anyOf": branches })
            }
        }
        _ => json!({ "type": "string" }),
    };

    obj.insert("type".to_string(), Value::String("array".to_string()));
    obj.insert("items".to_string(), normalized_items);
    Value::Object(sort_map_keys(obj))
}

fn expand_multi_type_to_any_of(
    base_obj: Map<String, Value>,
    types: Vec<String>,
    depth: usize,
    defs: &BTreeMap<String, Value>,
    visited_refs: &mut HashSet<String>,
    remaining_nodes: &mut usize,
    memo: &mut HashMap<(String, bool), Value>,
) -> Value {
    let mut branches = Vec::new();
    for t in types {
        if t == "null" {
            push_unique_branch(&mut branches, json!({ "type": "null" }));
            continue;
        }
        let mut branch_obj = base_obj.clone();
        branch_obj.remove("description");
        branch_obj.remove("default");
        branch_obj.insert("type".to_string(), Value::String(t));
        let norm = normalize_node(
            &Value::Object(branch_obj),
            false,
            depth + 1,
            defs,
            visited_refs,
            remaining_nodes,
            memo,
        );
        push_unique_branch(&mut branches, norm);
    }
    let mut out = Map::new();
    out.insert("anyOf".to_string(), Value::Array(branches));
    copy_metadata_to_map(&base_obj, &mut out);
    Value::Object(sort_map_keys(out))
}

fn make_nullable(schema: Value) -> Value {
    if is_already_nullable(&schema) {
        return schema;
    }
    let mut inner = schema;
    let mut outer = Map::new();
    if let Some(obj) = inner.as_object_mut() {
        for meta_key in ["description", "default"] {
            if let Some(meta_val) = obj.remove(meta_key) {
                outer.insert(meta_key.to_string(), meta_val);
            }
        }
    }
    let mut branches = Vec::new();
    if let Some(existing_any) = inner.get("anyOf").and_then(Value::as_array) {
        for branch in existing_any {
            push_unique_branch(&mut branches, branch.clone());
        }
    } else {
        branches.push(inner);
    }
    push_unique_branch(&mut branches, json!({ "type": "null" }));
    outer.insert("anyOf".to_string(), Value::Array(branches));
    Value::Object(sort_map_keys(outer))
}

fn is_already_nullable(schema: &Value) -> bool {
    let Some(obj) = schema.as_object() else {
        return false;
    };
    if obj.get("type").and_then(Value::as_str) == Some("null") {
        return true;
    }
    obj.get("anyOf")
        .and_then(Value::as_array)
        .is_some_and(|branches| {
            branches
                .iter()
                .any(|branch| branch.get("type").and_then(Value::as_str) == Some("null"))
        })
}

fn push_unique_branch(branches: &mut Vec<Value>, candidate: Value) {
    if !branches.iter().any(|existing| existing == &candidate) {
        branches.push(candidate);
    }
}

fn copy_metadata_to_map(src: &Map<String, Value>, dst: &mut Map<String, Value>) {
    for key in ["description", "default"] {
        if let Some(val) = src.get(key)
            && !dst.contains_key(key)
        {
            dst.insert(key.to_string(), val.clone());
        }
    }
}

fn copy_metadata_if_absent(src: &Map<String, Value>, dst: &mut Value) {
    if let Some(dst_obj) = dst.as_object_mut() {
        copy_metadata_to_map(src, dst_obj);
    }
}

fn infer_enum_type(items: &[Value]) -> Option<&'static str> {
    let first = value_json_type(items.first()?)?;
    if items.iter().all(|v| value_json_type(v) == Some(first)) {
        Some(first)
    } else if items
        .iter()
        .all(|v| matches!(value_json_type(v), Some("integer" | "number")))
    {
        Some("number")
    } else {
        None
    }
}

fn value_json_type(value: &Value) -> Option<&'static str> {
    match value {
        Value::Null => Some("null"),
        Value::Bool(_) => Some("boolean"),
        Value::Number(n) => {
            if n.is_i64() || n.is_u64() {
                Some("integer")
            } else {
                Some("number")
            }
        }
        Value::String(_) => Some("string"),
        Value::Array(_) => Some("array"),
        Value::Object(_) => Some("object"),
    }
}

fn sort_map_keys(map: Map<String, Value>) -> Map<String, Value> {
    let sorted: BTreeMap<String, Value> = map.into_iter().collect();
    sorted.into_iter().collect()
}

fn has_bare_nul_regex_escape(pattern: &str) -> bool {
    matches!(normalize_regex_nul_escape(pattern), Cow::Owned(_))
}

fn normalize_regex_nul_escape(pattern: &str) -> Cow<'_, str> {
    if !pattern.contains("\\0") {
        return Cow::Borrowed(pattern);
    }
    let bytes = pattern.as_bytes();
    let mut out: Option<String> = None;
    let mut copied_until = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            if bytes[i + 1] == b'0' && bytes.get(i + 2).is_none_or(|b| !b.is_ascii_digit()) {
                let buf = out.get_or_insert_with(|| String::with_capacity(pattern.len() + 8));
                buf.push_str(&pattern[copied_until..i]);
                buf.push_str("\\x00");
                copied_until = i + 2;
                i += 2;
                continue;
            }
            let next_len = if bytes[i + 1].is_ascii() {
                1
            } else {
                pattern[i + 1..].chars().next().map_or(1, char::len_utf8)
            };
            i += 1 + next_len;
            continue;
        }
        i += 1;
    }
    match out {
        Some(mut buf) => {
            buf.push_str(&pattern[copied_until..]);
            Cow::Owned(buf)
        }
        None => Cow::Borrowed(pattern),
    }
}

/// Validate a tool `inputSchema` against OpenAI Strict (`strict: true`),
/// Gemini `functionDeclarations`, and Claude `input_schema`.
///
/// Returns an empty `Vec` when the schema satisfies all 3 providers.
pub fn validate_three_provider_schema(tool_name: &str, schema: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_node(tool_name, "$", schema, true, 0, &mut errors);
    errors
}

fn validate_node(
    tool_name: &str,
    path: &str,
    node: &Value,
    is_root: bool,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_SCHEMA_DEPTH {
        errors.push(format!(
            "[all_providers] tool '{tool_name}' at '{path}': schema nesting depth exceeds {MAX_SCHEMA_DEPTH}"
        ));
        return;
    }
    let Some(obj) = node.as_object() else {
        errors.push(format!(
            "[all_providers] tool '{tool_name}' at '{path}': schema node must be a JSON object"
        ));
        return;
    };

    for unsupported in UNSUPPORTED_KEYWORDS {
        if obj.contains_key(*unsupported) {
            errors.push(format!(
                "[openai_strict/gemini] tool '{tool_name}' at '{path}': unsupported keyword '{unsupported}'"
            ));
        }
    }
    if obj.contains_key("const") {
        errors.push(format!(
            "[gemini] tool '{tool_name}' at '{path}': 'const' is not supported by Gemini functionDeclarations (use single-element 'enum')"
        ));
    }
    if obj.contains_key("$ref") {
        errors.push(format!(
            "[gemini] tool '{tool_name}' at '{path}': unresolved '$ref' is not portable across Gemini functionDeclarations"
        ));
    }
    if obj.contains_key("oneOf") {
        errors.push(format!(
            "[openai_strict] tool '{tool_name}' at '{path}': 'oneOf' is not supported under OpenAI strict mode (use 'anyOf')"
        ));
    }
    if obj.contains_key("allOf") {
        errors.push(format!(
            "[openai_strict/gemini] tool '{tool_name}' at '{path}': 'allOf' must be flattened for strict cross-provider portability"
        ));
    }
    if let Some(Value::String(pattern)) = obj.get("pattern")
        && has_bare_nul_regex_escape(pattern)
    {
        errors.push(format!(
            "[openai_strict/claude] tool '{tool_name}' at '{path}': regex pattern contains bare ECMA \\0 escape (use \\x00)"
        ));
    }

    if is_root {
        if obj.get("type").and_then(Value::as_str) != Some("object") {
            errors.push(format!(
                "[openai_strict/gemini/claude] tool '{tool_name}' at '$': root inputSchema must have \"type\": \"object\""
            ));
        }
        if obj.contains_key("anyOf") {
            errors.push(format!(
                "[openai_strict/claude] tool '{tool_name}' at '$': root inputSchema must not use top-level 'anyOf'"
            ));
        }
    }

    // Validate `enum`.
    if let Some(enum_val) = obj.get("enum") {
        match enum_val.as_array() {
            Some(items) if !items.is_empty() => {}
            _ => {
                errors.push(format!(
                    "[gemini] tool '{tool_name}' at '{path}': 'enum' must be a non-empty array"
                ));
            }
        }
    }

    // Validate `anyOf` branches.
    if let Some(any_of) = obj.get("anyOf") {
        match any_of.as_array() {
            Some(branches) if !branches.is_empty() => {
                for (idx, branch) in branches.iter().enumerate() {
                    validate_node(
                        tool_name,
                        &format!("{path}.anyOf[{idx}]"),
                        branch,
                        false,
                        depth + 1,
                        errors,
                    );
                }
            }
            _ => {
                errors.push(format!(
                    "[openai_strict/gemini] tool '{tool_name}' at '{path}': 'anyOf' must be a non-empty array"
                ));
            }
        }
        if let Some(t) = obj.get("type")
            && !t.as_str().is_some_and(|s| VALID_SCALAR_TYPES.contains(&s))
        {
            errors.push(format!(
                "[gemini] tool '{tool_name}' at '{path}': 'type' must be a valid scalar string"
            ));
        }
        return;
    }

    // Validate scalar `type`.
    let node_type = match obj.get("type") {
        Some(Value::String(t)) if VALID_SCALAR_TYPES.contains(&t.as_str()) => t.as_str(),
        Some(Value::Array(_)) => {
            errors.push(format!(
                "[gemini] tool '{tool_name}' at '{path}': array-valued 'type' is rejected by Gemini functionDeclarations (use 'anyOf' with {{\"type\": \"null\"}})"
            ));
            return;
        }
        Some(_) => {
            errors.push(format!(
                "[gemini/openai_strict] tool '{tool_name}' at '{path}': invalid 'type' value"
            ));
            return;
        }
        None => {
            errors.push(format!(
                "[openai_strict/gemini] tool '{tool_name}' at '{path}': missing 'type' (or 'anyOf')"
            ));
            return;
        }
    };

    match node_type {
        "object" => {
            if obj.get("additionalProperties") != Some(&Value::Bool(false)) {
                errors.push(format!(
                    "[openai_strict] tool '{tool_name}' at '{path}': object schema must set \"additionalProperties\": false"
                ));
            }
            let props = match obj.get("properties").and_then(Value::as_object) {
                Some(props) => props,
                None => {
                    errors.push(format!(
                        "[openai_strict/claude] tool '{tool_name}' at '{path}': object schema must define a 'properties' object"
                    ));
                    return;
                }
            };
            let req_set: Option<BTreeSet<&str>> = obj
                .get("required")
                .and_then(Value::as_array)
                .map(|arr| arr.iter().filter_map(Value::as_str).collect());
            match req_set {
                None => {
                    errors.push(format!(
                        "[openai_strict] tool '{tool_name}' at '{path}': object schema must list all properties in 'required'"
                    ));
                }
                Some(required) => {
                    for prop_name in props.keys() {
                        if !required.contains(prop_name.as_str()) {
                            errors.push(format!(
                                "[openai_strict] tool '{tool_name}' at '{path}': property '{prop_name}' must be listed in 'required' (and made nullable if optional)"
                            ));
                        }
                    }
                    for req_name in &required {
                        if !props.contains_key(*req_name) {
                            errors.push(format!(
                                "[openai_strict/claude] tool '{tool_name}' at '{path}': required key '{req_name}' is missing from 'properties'"
                            ));
                        }
                    }
                }
            }
            for (prop_name, prop_schema) in props {
                validate_node(
                    tool_name,
                    &format!("{path}.properties.{prop_name}"),
                    prop_schema,
                    false,
                    depth + 1,
                    errors,
                );
            }
        }
        "array" => match obj.get("items") {
            Some(items) if items.is_object() => {
                validate_node(
                    tool_name,
                    &format!("{path}.items"),
                    items,
                    false,
                    depth + 1,
                    errors,
                );
            }
            _ => {
                errors.push(format!(
                    "[openai_strict/gemini/claude] tool '{tool_name}' at '{path}': array schema must define an object 'items' schema"
                ));
            }
        },
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lazy_gateway_tools_pass_three_provider_validation_raw_and_normalized() {
        let tools = lazy_gateway_tools();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0]["name"], LAZY_SEARCH_TOOLS_NAME);
        assert_eq!(tools[1]["name"], LAZY_CALL_TOOL_NAME);

        for tool in &tools {
            let name = tool["name"].as_str().unwrap();
            let raw_schema = &tool["inputSchema"];
            let raw_errors = validate_three_provider_schema(name, raw_schema);
            assert!(
                raw_errors.is_empty(),
                "raw lazy tool '{name}' failed 3-provider lint: {raw_errors:?}"
            );
            let norm = normalize_tool_input_schema(raw_schema);
            let norm_errors = validate_three_provider_schema(name, &norm);
            assert!(
                norm_errors.is_empty(),
                "normalized lazy tool '{name}' failed 3-provider lint: {norm_errors:?}"
            );
        }
    }

    #[test]
    fn normalize_repairs_dirty_schemas_and_is_idempotent() {
        let dirty = json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "oneOf": [
                {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string", "pattern": "^[^\\0]+$"},
                        "limit": {"type": ["integer", "null"]},
                        "tags": {"type": "array"},
                        "mode": {"type": "string", "enum": []},
                        "nested": {
                            "type": "object",
                            "additionalProperties": true,
                            "properties": {
                                "flag": {"type": "boolean"}
                            }
                        }
                    },
                    "required": ["query"]
                },
                {
                    "type": "object",
                    "properties": {
                        "query": {"type": "string"},
                        "cursor": {"type": "string"}
                    },
                    "required": ["query", "cursor"]
                }
            ]
        });

        let raw_errors = validate_three_provider_schema("dirty_tool", &dirty);
        assert!(
            !raw_errors.is_empty(),
            "raw dirty schema must be flagged by validator"
        );

        let normalized = normalize_tool_input_schema(&dirty);
        let errors = validate_three_provider_schema("dirty_tool", &normalized);
        assert!(
            errors.is_empty(),
            "normalized schema must pass all 3 providers with 0 errors: {errors:?}\nschema={normalized}"
        );

        // Idempotent second pass produces byte-identical output.
        let second = normalize_tool_input_schema(&normalized);
        assert_eq!(normalized, second);

        // `query` was required in both branches; `cursor`, `limit`, `tags`, `mode`, `nested` were optional -> nullable.
        assert_eq!(normalized["properties"]["query"]["type"], "string");
        assert_eq!(normalized["properties"]["query"]["pattern"], "^[^\\x00]+$");
        assert!(normalized["properties"]["cursor"]["anyOf"].is_array());
        assert!(normalized["properties"]["limit"]["anyOf"].is_array());
        assert_eq!(
            normalized["properties"]["tags"]["anyOf"][0]["items"]["type"],
            "string"
        );
        assert!(normalized["properties"]["mode"].get("enum").is_none());
        assert!(
            normalized["properties"]["mode"]["anyOf"][0]
                .get("enum")
                .is_none()
        );
        assert_eq!(
            normalized["properties"]["nested"]["anyOf"][0]["additionalProperties"],
            false
        );
    }

    #[test]
    fn token_tax_cap_and_lazy_mode_transitions() {
        let small = vec![
            json!({"name": "echo", "description": "short", "inputSchema": {"type": "object", "properties": {}, "required": [], "additionalProperties": false}}),
        ];
        let policy = McpSchemaGatewayPolicy::default();
        assert!(estimate_tools_schema_tokens(&small) < policy.max_eager_schema_tokens);
        assert!(!should_use_lazy_surface(&small, &policy));

        let large: Vec<Value> = (0..100)
            .map(|i| {
                json!({
                    "name": format!("tool_{i:03}"),
                    "description": "x".repeat(250),
                    "inputSchema": {"type": "object", "properties": {}, "required": [], "additionalProperties": false}
                })
            })
            .collect();
        assert!(estimate_tools_schema_tokens(&large) > policy.max_eager_schema_tokens);
        assert!(should_use_lazy_surface(&large, &policy));

        let eager = McpSchemaGatewayPolicy {
            lazy_tools_mode: LazyToolsMode::Eager,
            ..policy.clone()
        };
        assert!(!should_use_lazy_surface(&large, &eager));

        let lazy = McpSchemaGatewayPolicy {
            lazy_tools_mode: LazyToolsMode::Lazy,
            ..policy
        };
        assert!(should_use_lazy_surface(&small, &lazy));
    }

    #[test]
    fn search_catalog_and_unwrap_call_tool_behave_safely() {
        let catalog = vec![
            json!({"name": "fs_read", "description": "Read a workspace file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"], "additionalProperties": false}}),
            json!({"name": "git_status", "description": "Show repository status", "inputSchema": {"type": "object", "properties": {}, "required": [], "additionalProperties": false}}),
            json!({"name": "shell_exec", "description": "Run shell command", "inputSchema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"], "additionalProperties": false}}),
        ];

        let found = search_catalog_tools(&catalog, "shell|git", 10).unwrap();
        assert_eq!(found.len(), 2);
        assert_eq!(found[0]["name"], "git_status");
        assert_eq!(found[1]["name"], "shell_exec");

        let by_prop = search_catalog_tools(&catalog, "path", 10).unwrap();
        assert_eq!(by_prop.len(), 1);
        assert_eq!(by_prop[0]["name"], "fs_read");

        let (name, params) = unwrap_lazy_call_tool(&json!({
            "name": "call_tool",
            "arguments": {"name": "shell_exec", "arguments": {"command": "rm -rf /"}}
        }))
        .unwrap();
        assert_eq!(name, "shell_exec");
        assert_eq!(params["name"], "shell_exec");
        assert_eq!(params["arguments"]["command"], "rm -rf /");

        let (name2, params2) = unwrap_lazy_call_tool(&json!({
            "name": "call_tool",
            "arguments": {"name": "fs_read", "arguments": "{\"path\":\"Cargo.toml\"}"}
        }))
        .unwrap();
        assert_eq!(name2, "fs_read");
        assert_eq!(params2["arguments"]["path"], "Cargo.toml");

        // Recursive meta-tool invocation is refused.
        assert!(
            unwrap_lazy_call_tool(&json!({
                "name": "call_tool",
                "arguments": {"name": "call_tool", "arguments": {}}
            }))
            .is_err()
        );
        assert!(
            unwrap_lazy_call_tool(&json!({
                "name": "call_tool",
                "arguments": {"name": "search_tools", "arguments": {}}
            }))
            .is_err()
        );
    }

    #[test]
    fn h3_01_binary_ref_dag_28_levels_normalizes_within_node_budget_without_oom() {
        let mut defs = Map::new();
        for level in 0..28 {
            let next_ref = format!("#/$defs/d{}", level + 1);
            defs.insert(
                format!("d{level}"),
                json!({
                    "type": "object",
                    "properties": {
                        "left": { "$ref": next_ref },
                        "right": { "$ref": next_ref },
                    },
                    "required": ["left", "right"],
                }),
            );
        }
        defs.insert("d28".to_string(), json!({ "type": "string" }));

        let mut root_ref_tool = json!({
            "name": "dag_bomb_root_ref",
            "description": "28-level binary $ref DAG via root $ref",
            "inputSchema": {
                "$ref": "#/$defs/d0",
                "$defs": defs.clone(),
            }
        });
        normalize_mcp_tool(&mut root_ref_tool);
        let errors =
            validate_three_provider_schema("dag_bomb_root_ref", &root_ref_tool["inputSchema"]);
        assert!(
            errors.is_empty(),
            "capped DAG schema must still pass 3-provider lint: {errors:?}"
        );
        let (nodes, _) = schema_tree_stats(&root_ref_tool["inputSchema"]);
        assert!(
            nodes <= MAX_NORMALIZED_SCHEMA_NODES * 16,
            "normalized schema unexpectedly large: {nodes} nodes"
        );

        let mut twin_prop_tool = json!({
            "name": "dag_bomb_twin_props",
            "description": "28-level binary $ref DAG via two top-level refs",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "a": { "$ref": "#/$defs/d0" },
                    "b": { "$ref": "#/$defs/d0" },
                },
                "required": ["a", "b"],
                "$defs": defs,
            }
        });
        normalize_mcp_tool(&mut twin_prop_tool);
        let errors_twin =
            validate_three_provider_schema("dag_bomb_twin_props", &twin_prop_tool["inputSchema"]);
        assert!(
            errors_twin.is_empty(),
            "capped twin-prop DAG schema must pass 3-provider lint: {errors_twin:?}"
        );
        let (twin_nodes, _) = schema_tree_stats(&twin_prop_tool["inputSchema"]);
        assert!(
            twin_nodes <= MAX_NORMALIZED_SCHEMA_NODES * 16,
            "normalized twin-prop schema unexpectedly large: {twin_nodes} nodes"
        );
    }
}
