# Extending ModelWarden — Architecture & Plugin Seams RFC (`0.2.1` / `0.3.0`)

ModelWarden is built around two complementary extension surfaces:

1. **Host Plugins (available today in `0.2.0`):** Connect any coding agent, IDE, or CLI harness to ModelWarden over the documented HTTP Hook API (`docs/plugin-api.md`). ModelWarden ships 7 first-party host plugins (Claude Code, Codex, OpenCode, ZCode, pi, Mistral Vibe, Antigravity) plus a minimal reference implementation (`examples/minimal-host-plugin/`).
2. **Out-of-Process Server-Side Extension Runner (planned for `0.2.1` / `0.3.0`):** Clean, process-isolated extension hooks that let operators and community developers plug custom scanners, notifiers, and audit sinks into the proxy pipeline without forking the Rust core.

---

## Design Principles: Clean Seams, Intact Security Boundaries

1. **Out-of-process only (JSON over stdio or local HTTP/Unix socket):** Extensions run as separate processes with explicit per-hook deadlines and bounded payload sizes — never as untrusted in-process shared libraries inside `mw-proxy`.
2. **Redacted payloads only:** Extensions receive redacted JSON views of tool calls, tool results, approval metadata, or audit events. They **never** receive raw provider API keys, OAuth tokens, dashboard credentials, signing keys, or license internals.
3. **Never weaken core safety blocks:** A server-side extension can **tighten** a decision (`Allow → Flag`, `Allow → Ask`, `Allow → Deny`, `Flag → Deny`), enrich annotations, dispatch approval notifications, or forward audit events — it can **never** downgrade a core hard self-protection `Block` (such as `owner_mode_state_tamper` or Day-8+ `modelwarden_protected_file`).
4. **Intact built-in licensing boundaries:** Built-in Professional and Enterprise features remain verified by ModelWarden's signed Ed25519 license contract. Extension hooks are a clean integration seam — not a mechanism to spoof built-in entitlements.

---

## Planned Extension Hook Points (`0.2.1` / `0.3.0`)

| Hook Point | Direction | Intended Use Cases |
|---|---|---|
| `pre_tool_evaluate` | Request → Verdict tightening | Org-specific policy checks, custom secret/PII regex packs, OPA/Rego policy engines, domain allowlists. |
| `post_tool_result` | Tool Output → Scan / Redact / Warn | Scanning indirect prompt injections in RAG chunks, `WebFetch`/`WebSearch` responses, and external MCP tool outputs before they re-enter the model context. |
| `approval_notifier` | Pending Approval → External Channel | Routing approval cards to Slack, Telegram, Discord, PagerDuty, or custom mobile push bridges (returning signed approve/deny callbacks). |
| `audit_sink` | Audit Event → External Store | Streaming structured JSON audit events to SIEMs (Splunk, Datadog, ClickHouse, OpenTelemetry collectors) or custom compliance archives. |

---

## Contributing Ideas & Feedback

If you are building a host plugin or want to shape the exact wire schema for `pre_tool_evaluate`, `post_tool_result`, `approval_notifier`, or `audit_sink`, open an issue or pull request against `modelwarden/modelwarden-ce`.
