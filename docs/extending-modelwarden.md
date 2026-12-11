# Extending ModelWarden — Host Plugins & Server-Side Extension Runner

ModelWarden provides two complementary extension surfaces in `0.3.0`:

1. **Host Plugins:** Connect any coding agent, IDE, or CLI harness to ModelWarden over the documented HTTP Hook API (`docs/plugin-api.md`). ModelWarden ships 7 first-party host plugins (Antigravity, Claude Code, Codex, OpenCode, Pi, Mistral Vibe, ZCode) plus a minimal reference implementation (`examples/minimal-host-plugin/`).
2. **Out-of-Process Server-Side Extension Runner:** Process-isolated hooks that let operators plug custom policy checks (`pre_tool_evaluate`), tool-output scanners (`post_tool_result`), end-of-turn completion/honesty evaluators (`stop_evaluate`, including the official `mw-ext-completion-guard` binary), and SIEM/telemetry sinks (`audit_sink`) directly into `mw-proxy` and `mw-proxy mcp` without modifying the Rust core.

`pre_tool_evaluate`, `post_tool_result`, `stop_evaluate`, and `audit_sink` ship in **all editions** (Community Edition, Free official binaries/Docker, and commercial tiers) and hot-reload automatically via configuration changes. Out-of-band remote approval bridges (`approval_notifier` hooks and signed `/v1/extensions/approvals/*` HMAC-SHA256 callbacks) are **Professional and Enterprise** only; Community Edition parses portable configs containing `approval_notifier` entries cleanly and strips them at runtime, using local interactive CLI approvals (`mw-proxy approvals list`, `approve`, `deny`) instead.

---

## Security Invariants (Enforced in Rust Core)

1. **Process isolation & stripped child env (`stdio`):** `stdio` extension hooks spawn with a cleared environment (`PATH`/`HOME` + vetted non-sensitive `env_allowlist` entries + explicit `env_refs` only; `MW_*`, `MODELWARDEN_*`, dynamic-linker/runtime hijack vars like `LD_PRELOAD`/`NODE_OPTIONS`/`PYTHONPATH`, provider API keys, and ambient secret variables are unconditionally stripped even if listed), process-group teardown (`killpg` on Unix / Job Objects on Windows), bounded payload reads (`max_payload_bytes`, default 256 KiB, clamped `<= 4 MiB`), per-hook & global concurrency limits, optional persistent worker pools (`worker_mode: "pooled"`), and strict per-call deadlines (`timeout_ms`, clamped `[50, 30_000]`).
2. **Hardened local `unix` and `http` transports:**
   - `unix` sockets are verified via `lstat` (non-symlink, `S_ISSOCK`, owned by the current user or root) before connecting.
   - `http` hooks enforce `redirect::Policy::none()`, `.no_proxy()`, fail-closed DNS/IP cloud-metadata SSRF blocking (`169.254.0.0/16`, `168.63.129.16`, `fe80::/10`, `fd00:ec2::254`, IPv4-mapped/compatible, and NAT64 prefixes), cleartext-secret guards (`http://` with `headers_refs` is loopback-only; use `https://` otherwise), and bounded streaming body reads.
3. **Unconditional pre-IPC redaction:** Every outgoing JSON-RPC payload and every extension-returned string (`reason`, `message`, `code`, `rule_id`, `tags`) passes through unconditional multi-pass secret scrubbing (URL userinfo/query secrets, auth headers, secret CLI flags/assignments even with shell metacharacters, `mw_core::redaction`, DLP secret scanning, and canonical ModelWarden token scrubbing). Raw provider credentials, `dashboard_auth_store`, and signing keys are never serialized into extension payloads.
4. **Monotonic `tighten_only` lattice:** `Allow < Flag < Ask < Deny`, with `combine_verdict(core, ext) = max(core, ext)`. Extensions can tighten or annotate a core verdict, never loosen one. Extension-tightened calls never mint auto-allow entries in `AllocationStore`.
5. **Core Hard Self-Protection Immunity:** `owner_mode_state_tamper`, `kill_switch`, `agent_plugin_switch_off` (`Block`), `modelwarden_protected_file` (`Block`), and `modelwarden_config_writer_launch` (`Block`) set `protected_lock: true` and unconditionally enforce `Deny`, even under `audit_only = true` or if an extension returns `allow`.
6. **Fail-closed parsing & owner-only config:** Malformed JSON-RPC envelopes, mismatched `id`s, timeouts, or unrecognized verdicts/actions fail closed according to each hook's `on_error` policy (`"deny"` default, `"flag"`, or `"allow"`) and record redacted diagnostics under `extension:<name>`. Mutating `extensions.*` through the admin API requires an owner session (refused for bearer tokens with `owner_only_setting`).

---

## Hook Points & JSON-RPC 2.0 Framing

All transports (`stdio`, `unix`, `http`) exchange JSON-RPC 2.0 requests and responses (newline-delimited for `stdio` and `unix`). Every response MUST include `"jsonrpc": "2.0"` and the exact matching `"id"` from the request.

| Hook Point | JSON-RPC Method | Edition Availability | Behavior |
|---|---|---|---|
| `pre_tool_evaluate` | `mw.extension.pre_tool_evaluate.v1` | Community Edition, Free, Pro, Enterprise | Tightens core verdicts (`allow`, `flag`, `ask`, `deny`) and attaches annotations (`code`, `rule_id`, `reason`, `tags`). Receives `harness`, `client_context`, `project_root`, `cwd`, `action_kind`, and canonical `target_paths`. |
| `post_tool_result` | `mw.extension.post_tool_result.v1` | Community Edition, Free, Pro, Enterprise | Scans MCP `tools/call` outputs, inbound LLM tool results (`role: "tool"`, `tool_result`, `function_call_output`), upstream `web_search_tool_result` / `mcp_call` blocks (buffered & streamed), and hook `PostToolUse` outputs. Supports `allow`, `warn`/`annotate`, `redact`, and `block`. |
| `stop_evaluate` | `mw.extension.stop_evaluate.v1` | Community Edition, Free, Pro, Enterprise | End-of-turn completion & honesty gate invoked by `POST /v1/hooks/stop` with a redacted proxy-verified `SessionLedgerSnapshot` and `CompletionGatePolicy`. Supports `allow`, `record_receipt`, and `bounce` (hard-capped at 1 bounce per task). Ships with the official `mw-ext-completion-guard` Rust extension crate. |
| `audit_sink` | `mw.extension.audit_sink.v1` | Community Edition, Free, Pro, Enterprise | Off-critical-path isolated per-hook queues delivering redacted `audit_event` records (with untruncated `accessed_paths`) and `session_health` events (`upstream_timeout`, `rate_limited`, `auth_expired`, `approval_wait`). Never blocks proxy traffic. |
| `approval_notifier` | `mw.extension.approval_notifier.v1` / `mw.extension.approval_snapshot.v1` | Commercial Pro & Enterprise only | Out-of-band remote approval cards & signed HMAC-SHA256 decision callbacks. Parsed cleanly in CE for config portability and stripped at runtime. |

---

## Configuration Example

Add an `extensions` block to `config.json`:

```json
{
  "extensions": {
    "enabled": true,
    "max_payload_bytes": 262144,
    "default_timeout_ms": 1500,
    "hooks": [
      {
        "name": "org-policy-guard",
        "enabled": true,
        "point": "pre_tool_evaluate",
        "transport": {
          "kind": "stdio",
          "command": "python3",
          "args": ["/path/to/org_policy_guard.py"],
          "env_allowlist": ["ORG_POLICY_ENV"],
          "worker_mode": "per_call"
        },
        "timeout_ms": 1500,
        "on_error": "deny",
        "tool_filter": ["Bash", "mcp:*"]
      },
      {
        "name": "tool-output-scanner",
        "enabled": true,
        "point": "post_tool_result",
        "transport": {
          "kind": "http",
          "url": "http://127.0.0.1:8787/rpc",
          "headers_refs": {
            "Authorization": { "kind": "environment", "name": "EXT_SCANNER_TOKEN" }
          }
        },
        "timeout_ms": 1500,
        "on_error": "deny",
        "tool_filter": ["mcp:*", "web_search"]
      },
      {
        "name": "local-siem-sink",
        "enabled": true,
        "point": "audit_sink",
        "transport": {
          "kind": "unix",
          "path": "/run/user/1000/modelwarden-audit-sink.sock"
        },
        "timeout_ms": 2000,
        "on_error": "allow"
      }
    ]
  }
}
```

### Minimal `pre_tool_evaluate` Response Schema

```json
{
  "jsonrpc": "2.0",
  "id": "<matching-request-id>",
  "result": {
    "verdict": "deny",
    "reason": "Deployment scripts require change-ticket annotation",
    "code": "change_ticket_required",
    "rule_id": "ORG-DEPLOY-001",
    "tags": ["compliance", "deploy"]
  }
}
```

### Minimal `post_tool_result` Response Schema

```json
{
  "jsonrpc": "2.0",
  "id": "<matching-request-id>",
  "result": {
    "action": "redact",
    "message": "Scrubbed internal banner from tool output",
    "redacted_content": "[REDACTED BY EXTENSION]",
    "code": "banner_scrubbed",
    "rule_id": "ORG-OUTPUT-002",
    "tags": ["output-hygiene"]
  }
}
```

Valid `post_tool_result` actions: `"allow"`, `"warn"` (alias `"annotate"` / `"flag"`), `"redact"` (requires `"redacted_content"`), and `"block"` (alias `"deny"`).

### Minimal `stop_evaluate` Response Schema (`mw-ext-completion-guard`)

Build the official completion-guard extension with `cargo build --locked --release -p mw-ext-completion-guard --bin mw-ext-completion-guard` and wire it as a `stdio` hook with `"point": "stop_evaluate"` (`"worker_mode": "pooled"`). Valid actions are `"allow"`, `"record_receipt"`, and `"bounce"` (server-clamped to at most 1 bounce per task):

```json
{
  "jsonrpc": "2.0",
  "id": "<matching-request-id>",
  "result": {
    "action": "bounce",
    "challenge": "You edited files without running verification tests afterward. Run the relevant tests before finishing.",
    "triggers": ["unverified_edits"],
    "code": "completion_guard_bounce",
    "rule_id": "mw-ext-completion-guard",
    "tags": ["completion_guard"]
  }
}
```

### Minimal `audit_sink` Acknowledgment

```json
{
  "jsonrpc": "2.0",
  "id": "<matching-request-id>",
  "result": { "ok": true }
}
```

---

## Contributing

Issues and pull requests for host plugins or Community Edition extension runner improvements are welcome against `modelwarden/modelwarden-ce`.
