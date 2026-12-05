# Minimal ModelWarden Host Plugin Example

A standalone, zero-dependency Node.js (18+) reference showing how to connect any custom AI coding agent or CLI harness to ModelWarden's `/v1/hooks/tool-call` and `/v1/hooks/tool-outcome` endpoints.

See [`../../docs/plugin-api.md`](../../docs/plugin-api.md) for the full wire specification.

## Quick Test

With a local ModelWarden proxy running on `http://127.0.0.1:3758`:

```bash
# Pre-tool check (prints nothing on "none", or {"decision":"deny","reason":"..."} on deny/ask)
echo '{"session_id":"demo-1","tool_name":"bash","tool_input":{"command":"ls -la"},"cwd":"/tmp"}' \
  | MODELWARDEN_CLIENT_API_KEY="your-client-key" \
    node modelwarden-hook.mjs pre_tool

# Post-tool outcome report (always silent, exit 0)
echo '{"session_id":"demo-1","tool_name":"bash","outcome":"ran"}' \
  | MODELWARDEN_CLIENT_API_KEY="your-client-key" \
    node modelwarden-hook.mjs post_tool
```

## Key Invariants Demonstrated

- **Fail-closed by default:** unreachable proxy, non-200 HTTP responses, timeouts, and malformed verdicts deny the call unless `MODELWARDEN_FAIL_OPEN=1`.
- **Never weakens verdicts:** `MODELWARDEN_FAIL_OPEN=1` never overrides an explicit `"deny"` or `"ask"` verdict from ModelWarden.
- **No secret leakage:** `MODELWARDEN_CLIENT_API_KEY` is sent only in `Authorization: Bearer` and never printed to stdout/stderr.
- **Identifiers only on `post_tool`:** tool inputs and tool outputs are never forwarded to `/v1/hooks/tool-outcome`.
