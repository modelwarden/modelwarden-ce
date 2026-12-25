# Security Policy

## Supported Versions

Security fixes are maintained for the current **ModelWarden Community Edition `0.2.x`** release line.

## Reporting a Vulnerability

If you discover a security vulnerability in ModelWarden Community Edition — including safety heuristic bypasses, parser differentials, judge prompt-injection escapes, credential-redaction leaks, file-access boundary escapes, or local privilege issues — please report it privately rather than opening a public issue.

- **Email:** `security@modelwarden.ai`
- **Subject line:** `[Security] <short description>`

### What to Include

To help us reproduce and assess the issue quickly, please include:

1. Affected component (for example, `mw-core`, `mw-proxy`, `mw-wrapper`, or a specific host plugin under `modelwarden/plugins/`).
2. Exact command, payload, HTTP request, or hook input that triggers the issue.
3. Minimal configuration needed to reproduce it (omit any real API keys, tokens, or personal credentials).
4. Expected safety behavior versus observed behavior.
5. Your OS, distribution/version, and Rust toolchain version (if built from source).

### Response Expectations

- We aim to acknowledge receipt of security reports within **3 business days**.
- We will investigate, validate the impact, and coordinate a fix and disclosure timeline with the reporter before public release.

## Scope

Security reports are in scope for:

- `mw-core` (command parser, heuristic engine, DLP/redaction, judge constitution & verdict parser, audit chain, kill switch, session modes)
- `mw-proxy` (loopback HTTP/SSE/WebSocket proxy, hook gateway, MCP stdio gateway, judge file guard, hot config reload)
- `mw-wrapper` (read-only file inspection, workspace boundary enforcement, and pure-`rustls` TLS 1.3 provider)
- Host plugins under `modelwarden/plugins/` (`agy_plugin`, `claude_code_plugin`, `codex_plugin`, `opencode_plugin`, `pi_plugin`, `vibe_plugin`, `zcode_plugin`)

## Security Model Notes & Threat-Model Assumptions

- **Loopback isolation:** ModelWarden Community Edition binds **strictly to loopback** (`127.0.0.1` / `::1` / `localhost`) and is designed as a single-host local safety proxy.
- **Same-UID local boundary (non-goal):** Sensitive runtime files (`config.json`, client keys, audit-chain keys, session mode state) are created with owner-only permissions (`0600` / `0700`) and checked against symlink/hardlink substitution. Those permissions protect against **other local users** on the host — they cannot isolate `mw-proxy` from unsandboxed processes running under the **same OS user (`UID`)**.
- **Upstream plaintext & judge masking:** Configured upstream model providers (and any configured BYO judge) receive request payloads in plaintext over TLS 1.3. `mw-core::judge_mask` masks literal secrets before external BYO judge egress, while outbound user prompts/context sent to your primary upstream provider follow your configured route and DLP settings.
- **Audit log tamper-evidence:** Redacted hash-chained (and optionally Ed25519-signed) audit logs provide tamper-evidence against non-root / non-owner edits and silent truncation, assuming the signing key and log archive are protected from the same attacker.
- **Kill switch:** The kill switch is controlled via config/API/dashboard runtime state (`kill_switch.active`) and an owner-only platform runtime sentinel directory (`$MODELWARDEN_KILL_SWITCH_SENTINEL`, systemd `$RUNTIME_DIRECTORY/modelwarden.kill`, `$XDG_RUNTIME_DIR/modelwarden/modelwarden.kill`, or `$XDG_STATE_HOME/modelwarden/run/modelwarden.kill` on Linux; the validated per-user private runtime root on macOS/Windows). ModelWarden does **not** use a predictable `/tmp` sentinel file: untrusted, symlinked, or world-writable sentinel paths fail closed, and legacy pre-v0.5.0 `/tmp/modelwarden.kill` entries are migrated to the owner-only runtime path on load.
- **Inspection scope (tool/action safety):** ModelWarden inspects **tool and action calls** (shell commands, file operations, MCP `tools/call`, and tool-call arguments/egress), not arbitrary conversational prose safety or general content moderation.
- **Local interactive approvals & fail-closed fallback:** In Community Edition, pending `Ask` verdicts (including live `mw-proxy mcp` holds) are reviewed locally via `mw-proxy approvals list`, `mw-proxy approve <token>`, and `mw-proxy deny <token>`. When `approvals.mode` is `"off"` or a pending request expires without an operator decision, `Ask` fails closed to `Deny`.
- **TLS 1.3 cryptography:** Transport uses pure-Rust `rustls` (`ring` + `fips203`) with **hybrid FIPS 203 ML-KEM-768** post-quantum key exchange (`X25519MLKEM768`) enabled by default (opt-out available via `proxy.tls.post_quantum_key_exchange = false`, with an explicit downgrade warning) and zero OpenSSL / zero RSA dependencies.
