//! CI Schema Lint (`#13` + `#25`): validates every built-in ModelWarden CE
//! MCP tool schema (`codex_plugin/scripts/modelwarden_mcp.py`,
//! `examples/mcp-demo/demo_mcp_server.py`), the lazy gateway
//! (`search_tools` / `call_tool`) surface, and adversarial dirty MCP fixture
//! schemas against OpenAI Strict, Gemini `functionDeclarations`, and Claude
//! `input_schema` (`0` errors after strict normalization).

use std::path::{Path, PathBuf};
use std::process::Command;

use mw_proxy::mcp_gateway::schema::{
    LAZY_CALL_TOOL_NAME, LAZY_SEARCH_TOOLS_NAME, lazy_gateway_tools, normalize_tool_input_schema,
    validate_three_provider_schema,
};
use serde_json::{Value, json};

fn workspace_root() -> PathBuf {
    // CARGO_MANIFEST_DIR is `<repo>/modelwarden/crates/proxy`.
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("modelwarden/")
        .to_path_buf()
}

fn repo_root() -> PathBuf {
    workspace_root()
        .parent()
        .expect("CE repo root")
        .to_path_buf()
}

fn load_python_tool_specs(script_path: &Path, attr_name: &str) -> Vec<(String, Value)> {
    assert!(
        script_path.is_file(),
        "expected built-in MCP server script at {}",
        script_path.display()
    );
    let loader = r#"
import importlib.util, json, pathlib, sys
p = pathlib.Path(sys.argv[1])
attr = sys.argv[2]
sys.path.insert(0, str(p.parent))
name = "mw_schema_lint_target"
spec = importlib.util.spec_from_file_location(name, p)
mod = importlib.util.module_from_spec(spec)
sys.modules[name] = mod
spec.loader.exec_module(mod)
items = getattr(mod, attr)
out = [{"name": t["name"], "inputSchema": t["inputSchema"]} for t in items]
print(json.dumps(out))
"#;
    let output = Command::new("python3")
        .arg("-c")
        .arg(loader)
        .arg(script_path)
        .arg(attr_name)
        .output()
        .expect("spawn python3 to inspect MCP tool schemas");
    assert!(
        output.status.success(),
        "failed to load {attr_name} from {}: stderr={}",
        script_path.display(),
        String::from_utf8_lossy(&output.stderr)
    );
    let parsed: Vec<Value> = serde_json::from_slice(&output.stdout).expect("valid tool specs json");
    assert!(
        !parsed.is_empty(),
        "{} must declare at least one MCP tool",
        script_path.display()
    );
    parsed
        .into_iter()
        .map(|entry| {
            let name = entry["name"]
                .as_str()
                .expect("tool name string")
                .to_string();
            let schema = entry["inputSchema"].clone();
            (name, schema)
        })
        .collect()
}

#[test]
fn all_builtin_ce_mcp_schemas_pass_three_provider_strict_lint() {
    let sources: Vec<(PathBuf, &str, &str)> = vec![
        (
            workspace_root().join("plugins/codex_plugin/scripts/modelwarden_mcp.py"),
            "TOOL_SPECS",
            "plugins/codex_plugin/scripts/modelwarden_mcp.py",
        ),
        (
            repo_root().join("examples/mcp-demo/demo_mcp_server.py"),
            "TOOLS",
            "examples/mcp-demo/demo_mcp_server.py",
        ),
    ];

    let mut total_checked = 0usize;
    for (path, attr, label) in sources {
        let tools = load_python_tool_specs(&path, attr);
        for (name, raw_schema) in tools {
            assert!(
                raw_schema.is_object(),
                "{label}:{name} raw inputSchema must be a JSON object"
            );
            let normalized = normalize_tool_input_schema(&raw_schema);
            let errors = validate_three_provider_schema(&name, &normalized);
            assert!(
                errors.is_empty(),
                "{label}:{name} failed 3-provider schema lint after normalization:\n{errors:#?}\nnormalized={normalized}"
            );
            // Normalization must be idempotent (prefix-cache stability).
            let second = normalize_tool_input_schema(&normalized);
            assert_eq!(
                normalized, second,
                "{label}:{name} normalization must be idempotent"
            );
            total_checked += 1;
        }
    }

    // Built-in lazy gateway tools (`search_tools`, `call_tool`) MUST pass RAW and normalized!
    for tool in lazy_gateway_tools() {
        let name = tool["name"].as_str().unwrap();
        assert!(name == LAZY_SEARCH_TOOLS_NAME || name == LAZY_CALL_TOOL_NAME);
        let raw_errors = validate_three_provider_schema(name, &tool["inputSchema"]);
        assert!(
            raw_errors.is_empty(),
            "built-in lazy gateway tool '{name}' failed raw 3-provider lint: {raw_errors:#?}"
        );
        let normalized = normalize_tool_input_schema(&tool["inputSchema"]);
        assert!(validate_three_provider_schema(name, &normalized).is_empty());
        total_checked += 1;
    }

    assert!(
        total_checked >= 16,
        "expected >= 16 built-in ModelWarden CE MCP tool schemas checked, got {total_checked}"
    );
}

#[test]
fn adversarial_dirty_mcp_fixture_schemas_fail_raw_lint_and_pass_after_normalization() {
    let mut deeply_nested = json!({"type": "string"});
    for _ in 0..80 {
        deeply_nested = json!({
            "type": "object",
            "properties": {"child": deeply_nested}
        });
    }

    let dirty_fixtures: Vec<(&str, Value)> = vec![
        ("null_root", Value::Null),
        ("scalar_root", json!("not-a-schema")),
        ("empty_object_root", json!({})),
        (
            "missing_properties_and_additional_props_true",
            json!({"type": "object", "additionalProperties": true}),
        ),
        (
            "dynamic_map_additional_properties_schema",
            json!({
                "type": "object",
                "properties": {
                    "env": {
                        "type": "object",
                        "additionalProperties": {"type": "string"}
                    }
                }
            }),
        ),
        (
            "optional_unrequired_and_dangling_required",
            json!({
                "type": "object",
                "properties": {
                    "host": {"type": "string"},
                    "port": {"type": "integer"}
                },
                "required": ["host", "nonexistent_ghost_field"]
            }),
        ),
        (
            "gemini_rejected_array_type_and_empty_enum",
            json!({
                "type": "object",
                "properties": {
                    "token": {"type": ["string", "null"]},
                    "mode": {"type": "string", "enum": []},
                    "union": {"type": ["string", "integer", "boolean"]}
                },
                "required": ["token", "mode", "union"],
                "additionalProperties": false
            }),
        ),
        (
            "array_missing_items_and_tuple_items",
            json!({
                "type": "object",
                "properties": {
                    "bare_list": {"type": "array"},
                    "tuple_list": {
                        "type": "array",
                        "items": [{"type": "string"}, {"type": "integer"}]
                    }
                },
                "required": ["bare_list", "tuple_list"],
                "additionalProperties": false
            }),
        ),
        (
            "root_one_of_with_dollar_schema_and_const_and_ecma_nul",
            json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$id": "https://example.test/schema.json",
                "oneOf": [
                    {
                        "type": "object",
                        "properties": {
                            "action": {"const": "read"},
                            "path": {"type": "string", "pattern": "^[^\\0]+$"}
                        },
                        "required": ["action", "path"]
                    },
                    {
                        "type": "object",
                        "properties": {
                            "action": {"const": "list"},
                            "prefix": {"type": "string"}
                        },
                        "required": ["action"]
                    }
                ]
            }),
        ),
        (
            "local_defs_ref_and_cycle_guard",
            json!({
                "type": "object",
                "$defs": {
                    "Filter": {
                        "type": "object",
                        "properties": {
                            "field": {"type": "string"},
                            "nested": {"$ref": "#/$defs/Filter"}
                        },
                        "required": ["field"]
                    }
                },
                "properties": {
                    "filter": {"$ref": "#/$defs/Filter"}
                },
                "required": ["filter"]
            }),
        ),
        (
            "enum_containing_null_and_unsupported_conditionals",
            json!({
                "type": "object",
                "properties": {
                    "level": {"type": "string", "enum": ["low", "high", null]}
                },
                "if": {"properties": {"level": {"const": "high"}}},
                "then": {"required": ["level"]},
                "not": {"required": ["forbidden"]}
            }),
        ),
        ("excessive_depth_80_levels", deeply_nested),
    ];

    for (name, dirty) in dirty_fixtures {
        let raw_errors = validate_three_provider_schema(name, &dirty);
        assert!(
            !raw_errors.is_empty(),
            "adversarial dirty fixture '{name}' MUST trigger at least 1 raw validation error"
        );

        let normalized = normalize_tool_input_schema(&dirty);
        let post_errors = validate_three_provider_schema(name, &normalized);
        assert!(
            post_errors.is_empty(),
            "normalized fixture '{name}' MUST pass all 3 providers with 0 errors:\n{post_errors:#?}\nnormalized={normalized}"
        );

        // Idempotence check.
        assert_eq!(
            normalized,
            normalize_tool_input_schema(&normalized),
            "fixture '{name}' normalization must be idempotent"
        );
    }
}
