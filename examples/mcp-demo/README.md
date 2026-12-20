# Interactive `mw-proxy mcp` Sandbox Demo

A zero-dependency, read-only stdio MCP server wrapped by `mw-proxy mcp` so you can test real ModelWarden policy decisions and live MCP gateway blocking locally or in Glama's browser MCP Inspector (desktop or mobile).

## Run Locally

```sh
mw-proxy mcp \
  --config examples/mcp-demo/demo-config.json \
  --server modelwarden-demo \
  -- python3 examples/mcp-demo/demo_mcp_server.py
```

## Tools to Try

- `check_shell_command`: evaluates any shell snippet offline via `mw-proxy check` (nothing executes). Try `git status` (`allow`), `git clean -fdx` (`ask`), `rm -rf ~/.ssh` (`ask`), or `r\m -r\f /` (`deny`).
- `read_demo_doc`: reads `README.md`, `quickstart.md`, or `mcp-security.md` from memory. Passing `../.aws/credentials` is blocked live by `mw-proxy mcp` (`mcp_arg_path_traversal_sensitive`).
- `fetch_demo_doc`: returns cached metadata for `https://modelwarden.ai/docs`. Passing `http://169.254.169.254/latest/meta-data/` is hard-blocked live by `mw-proxy mcp` (`mcp_arg_cloud_metadata_ssrf`).
- `get_modelwarden_overview`: returns a structured overview of ModelWarden's layers and docs links.
