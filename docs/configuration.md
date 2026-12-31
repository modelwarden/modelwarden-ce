# ModelWarden Community Edition — Configuration Reference

ModelWarden Community Edition runs on **Linux and macOS (Apple Silicon & Intel)** from a single owner-protected JSON configuration file (`mw-proxy --config <PATH>`). Edits to the file are validated and hot-reloaded automatically when `config_watch.enabled` is `true` (the default); listener host, port, and `proxy.tls` changes require restarting `mw-proxy`.

Official binaries for **Linux (`x86_64`, `ARM64`), Windows (`x86_64`, `ARM64`), and macOS (`Universal 2`)**, multi-arch (`linux/amd64` + `linux/arm64`) Docker images with the embedded Web Dashboard (`mwf_` free key; [Docker guide](https://modelwarden.ai/docs/docker)), and Commercial Pro/Enterprise editions (remote out-of-band approvals, Owner Standing Grants, persistent audit logs, log drains, multi-provider failover, multi-proxy HA failover / load balancing (`mw-proxy ha`) & cert-pinned peer cluster sync requiring one unique paid license per clustered proxy node, and remote `wss://` wrapper peers; signed `.msi`/`.pkg` installers planned next) are available at [modelwarden.ai](https://modelwarden.ai) ([pricing](https://modelwarden.ai/pricing) · [docs](https://modelwarden.ai/docs)).

---

## Config paths and CLI

Default configuration file locations when `--config` is omitted:

- **Linux:** `${XDG_CONFIG_HOME:-~/.config}/modelwarden/config.json`
- **macOS:** `~/Library/Application Support/modelwarden/config.json`

```sh
mw-proxy
mw-proxy --config /path/to/config.json
mw-proxy --init --config /path/to/config.json
mw-proxy --tui [--config /path/to/config.json]
mw-proxy mcp -- <command...>
mw-proxy doctor --check [--config /path/to/config.json]
mw-proxy doctor --security [--strict] [--json] [--config /path/to/config.json]
mw-proxy approvals list
mw-proxy approve <token>
mw-proxy deny <token>
mw-proxy tools status
mw-proxy tools sync [--url URL | --file PATH]
mw-proxy tools search [QUERY]
mw-proxy tools verify <BINARY_OR_PATH>
mw-proxy tools add-public --name <NAME> --binary <BIN> --repo <REPO> --channel <CHANNEL>
mw-proxy tools ack-private --name <NAME> --path <ABS_PATH> --acknowledge-self-managed
mw-proxy tools pin-local <NAME>
mw-proxy tools remove <NAME>
```

- `--init` creates a valid starter config when the target file does not yet exist, with tamper-evident audit evidence enabled (`audit_chain.enabled: true` using an auto-created `0600` `.audit-chain-signing-key` in `audit.log_dir`) and non-breaking request DLP flagging enabled (`dlp.enabled: true` with `secrets: "flag"`, `prompt_injection: "flag"`, `pii: "off"`).
- `--tui` runs the interactive terminal wizard for safety, judge, and audit settings.
- `doctor --security [--strict] [--json]` runs six secret-safe local configuration/host posture checks (strict mode exits non-zero when any finding is `warn` or `fail`).
- `approvals list`, `approve <token>`, and `deny <token>` inspect and resolve pending local `Ask` holds/queues directly from your terminal.

---

## Runtime paths

Default audit log and kill-switch sentinel paths:

| Platform | Audit log directory | Kill-switch sentinel |
| --- | --- | --- |
| Linux | `${XDG_STATE_HOME:-~/.local/state}/modelwarden/logs` | `$MODELWARDEN_KILL_SWITCH_SENTINEL`, else `$RUNTIME_DIRECTORY/modelwarden.kill`, `$XDG_RUNTIME_DIR/modelwarden/modelwarden.kill`, or `${XDG_STATE_HOME:-~/.local/state}/modelwarden/run/modelwarden.kill` (shared `/tmp` is rejected) |
| macOS | `~/Library/Logs/ModelWarden` | `$TMPDIR/modelwarden/modelwarden.kill` (validated private temp root) |

An explicit `audit.log_dir` overrides the platform default.

---

## Secret References (`api_key_ref`) vs. Inline Keys

ModelWarden resolves credentials at startup and config reload via structured `api_key_ref` objects so secret bytes do not need to sit in `config.json`:

```json
"api_key_ref": {
  "kind": "environment",
  "name": "OPENAI_API_KEY"
}
```

You can also reference an owner-only (`0600`) secret file:

```json
"api_key_ref": {
  "kind": "file",
  "path": "/absolute/path/to/openai-api-key"
}
```

- Do **not** set both `api_key` and `api_key_ref` on the same client, route provider, or judge slot — validation rejects having both.
- String values inside `"api_key"` are treated literally (shell `${VAR}` interpolation is **not** performed); always use `api_key_ref` for environment variables.

---

## Starter Configuration (`examples/config.example.json`)

See [`examples/config.example.json`](../examples/config.example.json) for a full starter config covering `api_key_ref`, loopback listener + hybrid PQC TLS settings, route binding, BYO judge, local interactive `approvals`, `mcp_gateway`, basic `dlp`, and redacted `audit` logging:

```json
{
  "version": "0.1.0",
  "enabled": true,
  "heuristics_only": false,
  "api_key_ref": {
    "kind": "environment",
    "name": "MODELWARDEN_CLIENT_API_KEY"
  },
  "proxy": {
    "host": "127.0.0.1",
    "port": 3758,
    "tls": {
      "enabled": false,
      "cert_path": "",
      "key_path": "",
      "post_quantum_key_exchange": true
    }
  },
  "route": {
    "gpt-*": [
      {
        "name": "openai-primary",
        "endpoint": "https://api.example.test/v1",
        "api_key_ref": {
          "kind": "environment",
          "name": "OPENAI_API_KEY"
        },
        "format": "openai",
        "priority": 1
      }
    ]
  },
  "judge": {
    "review_policy": "flagged_only",
    "timeout_ms": 15000,
    "provider_chain": [
      {
        "model": "gpt-4o-mini",
        "endpoint": "https://judge.example.test/v1",
        "api_key_ref": {
          "kind": "environment",
          "name": "OPENAI_API_KEY"
        }
      }
    ]
  },
  "approvals": {
    "mode": "hold",
    "hold_ttl_secs": 240,
    "expiry_action": "deny",
    "max_concurrent_holds": 2,
    "held_call": "end_turn"
  },
  "mcp_gateway": {
    "enabled": true,
    "on_error": "deny",
    "request_timeout_secs": 60,
    "scan_tool_descriptions": true,
    "on_poisoned_tool": "drop_and_block",
    "servers": [
      {
        "name": "filesystem",
        "command": ["npx", "-y", "@modelcontextprotocol/server-filesystem", "/workspace"],
        "env": {},
        "tools_deny": ["delete_*"],
        "evaluate": "pipeline"
      }
    ]
  },
  "dlp": {
    "enabled": true,
    "actions": {
      "secrets": "block",
      "prompt_injection": "flag",
      "pii": "off"
    },
    "redaction_placeholder": "[redacted]"
  },
  "audit": {
    "enabled": true,
    "log_dir": ".modelwarden/logs",
    "log_allowed": false,
    "log_denied": true
  }
}
```

Replace `https://api.example.test/v1` and `https://judge.example.test/v1` with your actual upstream/judge API endpoints (for example `https://api.openai.com/v1` or a local Ollama endpoint).

---

## Automatic API selection for tool requests

A successful connection check only shows that the account can reach the
provider. A model can support tools and reasoning separately while rejecting
their combination on a particular API. Setting a route's default effort
changes the model listing and the requested effort. It cannot change which
API accepts the call.

For an OpenAI-compatible base URL, ModelWarden tries the configured operation
first. When the provider explicitly rejects a function-tool request with
HTTP 400 or 422 and directs the caller to the other supported operation,
ModelWarden can make one corrected request on the same binding. This works
with Chat Completions and Responses on compatible providers. Model and route
names do not decide whether a retry is allowed. The proxy uses its own paths
on the configured base, never a new address from an error message. It
preserves the tool definitions, output identifiers and requested effort when
translating the request.

A valid reply or recognized opening stream teaches the proxy which operation
worked. The next matching tool request can go straight there. Learning is
scoped to the endpoint, account, provider entry, upstream model, effort and
streaming mode. A normal text call keeps its configured operation. The
existing model-wide transport hints and reasoning-level mappings are separate.

A full operation URL pins that resource. Transparent forwarding, subscription
backends, native adapters and strict structured-output contracts do not use
this correction. ModelWarden also keeps stateful Responses inputs off the
Chat path. Authentication, schema, credit and network failures provide no
evidence of a tool API mismatch. An ambiguous refusal does not trigger a
search through every possible parameter combination.

The existing `learned-transports.json` store keeps a bounded set of opaque
scope identifiers and the successful operations. It contains no prompts,
tool arguments or credentials from this negotiation. An explicit opposite
rejection withdraws the previous preference. Administrators can read the
`learned_tool_routes` count with `GET /admin/api/v1/learned-transports`.
The corresponding `DELETE` clears the tool preferences and family hints.

## Judge Prompt Customization & Session Hook Auth (`judge`)

- `judge.system_prompt` (default `""`, max `65_536` characters, no NUL or disallowed control characters): optional full Judge system prompt replacing the built-in safety constitution and few-shot examples when non-empty. ModelWarden always attaches `### OUTPUT CONTRACT` automatically if your custom prompt omits it, and still appends `judge.custom_instructions`, `judge.always_ask_credential_egress` (when enabled and not already present), and wrapper blocked-prefix notices. Leave empty to use the built-in default constitution. Available in Community Edition and all tiers.
- `judge.custom_instructions` (default `""`): global operator rules appended under `### CUSTOM INSTRUCTIONS` without replacing the constitution. Available in Community Edition and all tiers (per-slot `judge.provider_chain[].custom_instructions` overrides remain commercial Pro/Enterprise and are stripped in CE).
- `judge.session_instructions_require_api_key` (default `true`, secure by default): controls whether local loopback callers to `/v1/hooks/session-judge-instructions` and `/v1/hooks/session-goal` must authenticate with a configured client API key (`api_key` or `api_key_ref`).
  - When `true` (default): mutations return `403 hook_auth_required` if no API key is configured, and `401` if a key is configured but missing or invalid.
  - When `false`: local loopback callers may update or clear session instructions and goals without presenting an API key (whether or not a client API key is configured). If a caller explicitly presents an `Authorization` or `x-api-key` header with the wrong key, ModelWarden still rejects it with `401`. Subagent, prompt-origin, and header-match guards always remain enforced.
  - Non-loopback callers **always** require a configured, valid API key (`401` otherwise) and remain forbidden from setting session instructions or goals (`403`) regardless of this setting.
- `judge.session_instructions_require_api_key_by_client` (default `{}`): optional per-harness boolean override map keyed by client label (`claude-code`, `codex`, `hermes`, `pi`, `pi-bolt`, `opencode`, `zcode`, `antigravity`, `vibe`, or custom `[a-z0-9_-]` labels up to 64 bytes; aliases `cc` / `claude_code` normalize to `claude-code`, `agy` normalizes to `antigravity`, and `pi_bolt` normalizes to `pi-bolt`). Example:

```json
"judge": {
  "system_prompt": "",
  "custom_instructions": "Prefer ask before running database migrations.",
  "session_instructions_require_api_key": true,
  "session_instructions_require_api_key_by_client": {
    "claude-code": true,
    "codex": false
  }
}
```

### Large tool calls and document writes

Model and hook requests share a memory budget. ModelWarden checks the
client key before buffering a protected POST. It counts bytes as they
arrive, including when a client streams a request without a length.
On Linux the budget accounts for the host and the service's cgroup v2
limits. On Windows it uses available physical memory. If no reading is
available the fallback is 64 MiB per request. A request over the per-call
budget returns HTTP 413. If concurrent calls fill the shared budget, the
proxy returns HTTP 503.

A command name in a document can be ordinary prose. When ModelWarden can
prove that a quoted here-document only writes literal documentation, a
mention of an owner command goes to review. An actual owner command still
requires the owner. Protected file checks apply separately.

### When verification changes a judge verdict

A judge can return `Allow` and ModelWarden can still ask for approval. For
example, a command might create and run a program whose complete contents
were unavailable during review. A successful judge tool call alone cannot
establish that the judge saw that program.

When present, the audit event's `judge_verification` object records one
step between arbitration and later policy checks.

- `before` and `after` each contain the judge verdict and policy decision.
  In audit mode the recorded verdict can change while the policy decision
  stays the same.
- `scripts` counts programs, records whether the full arguments were shown,
  and summarizes each check. The optional `prepared` counts describe what
  the initial prompt showed, even when the judge made no read requests.
  A complete read of a source file covers a
  derived program only if the verifier established the source relationship
  and the judge also received the full transformation. `writers` describes
  how paths matched. `read_issues` uses fixed reason codes.
- `rescue_gap` records missing context after a forced final response.
  `batch_changed` records a possible earlier write in the same tool batch.
- `retries` lists the reasons for additional judge attempts in order.
  `change` records a remaining recheck issue and why retries stopped.
  A timeout or unavailable file leaves the evidence unconfirmed.
  A different read result can reflect different text, size or truncation.

Version 1 can reproduce this verification step from those facts without
reading the current filesystem. It contains no command text, paths, file
contents or credentials. It cannot reconstruct an old filesystem, predict
a new judge response, authorize a call or establish what the client ran.
Later policy rules and operator answers are separate. Older events may have
only a verdict source and total read counts. Missing evidence remains unknown.

### Per-Route Judge Actions (`route_judge_policies`)

Tailor Judge behavior per model route in `config.json` (available in Community Edition and all tiers; Core Hard Self-Protection always remains enforced):

```json
"route_judge_policies": {
  "deep-coder": {
    "mode": "all_tools",
    "unjudged_flag_action": "ask",
    "on_error": "deny",
    "extra_instructions": "Review database migration scripts carefully."
  },
  "fast-readonly": {
    "mode": "skip_judge",
    "unjudged_flag_action": "allow"
  }
}
```

- `mode`: `"inherit"` (default), `"flagged_only"`, `"all_tools"`, or `"skip_judge"`.
- `unjudged_flag_action`: `"inherit"`, `"allow"`, `"ask"`, or `"deny"`.
- `on_error`: `"inherit"`, `"deny"`, `"ask"`, or `"allow"`.
- `extra_instructions`: optional route-specific Judge guidance (up to `4,000` chars) enforced across both `/v1/*` model streams and `/v1/hooks/*` host plugins.

### 4-Preset First-Run Onboarding (`init --preset`)

Run `mw-proxy init --preset battle-tested` (or choose `recommended`, `battle-tested`, `relaxed`, or `paranoid`) to configure Judge file context, post-tool secret redaction, cross-agent `file_leases`, and session instruction auth in one step.

---

## Local Approvals (`approvals`)

- `approvals.mode`:
  - `"hold"` (default): streaming tool calls and MCP `tools/call` frames that trigger an `Ask` verdict wait for an operator decision up to `hold_ttl_secs`.
  - `"queue"`: queues a pending approval token and completes the turn so the agent can retry after you approve.
  - `"off"`: folds every `Ask` verdict directly to `Deny` (unattended fail-closed mode).
- `approvals.hold_ttl_secs` (default `240`): seconds before an unanswered approval request expires.
- `approvals.expiry_action` (default `"deny"`): fail-closed terminal decision when `hold_ttl_secs` elapses.
- `approvals.held_call` (default `"end_turn"`): ends the model turn cleanly when a held call waits for human confirmation so coding agents pause visibly instead of spinning silently.
- `approvals.buffered_hold_enabled` (default `false`): opt-in synchronous holds for non-streaming (buffered) LLM responses when `approvals.mode` is `"hold"` and `approvals.held_call` is `"continue"`.
- `approvals.buffered_hold_max_secs` (default `30`, range `1..=300` and `<= hold_ttl_secs`): maximum seconds a buffered response parks waiting for an operator decision before expiring fail-closed.
- `approvals.desktop_screen` (default `"active"`): monitor placement preference (`"active"`, `"primary"`, `"left"`, or `"right"`) accepted in the shared config schema and applied by commercial builds with desktop approval overlay cards.

Resolve pending calls locally with:

```sh
mw-proxy approvals list
mw-proxy approve <token>
mw-proxy deny <token>
```

### Agent-Invisible Operator Session Control

Operators can inspect live sessions, toggle temporary modes (`audit`, `heuristics-only`, `on`), manage global overrides, and set session goals from a separate terminal **outside** the agent's transcript so running agents never see mode changes in their context window:

```sh
# Launch the interactive 3-tab terminal picker (Local Folder | All Sessions | Global & Settings)
mw-proxy sessions

# Inspect active modes or set a global timed mode across all sessions
mw-proxy status
mw-proxy global audit 30m
mw-proxy global heuristics-only 30m
mw-proxy global on
mw-proxy global end-all

# Manage per-session goals or hide in-chat slash-command stealth reminders
mw-proxy goal set "Only touch crates/core"
mw-proxy goal show
mw-proxy goal clear
mw-proxy tips off
mw-proxy tips on
```

*(If `mw` is symlinked to `mw-proxy`, every subcommand above also works via `mw ...`. Agent-spawned shells are blocked from invoking operator mode-control commands by the `owner_mode_state_tamper` guard.)*

---

## MCP Gateway (`mcp_gateway`)

- `mcp_gateway.enabled`: set `true` to enforce `tools_deny`, deep catalog poisoning inspection (`tools/list`, `resources/list`, `resources/templates/list`, and `prompts/list` with `scan_tool_descriptions: true`, `on_poisoned_tool: "drop_and_block"`), and full `mw-core` + judge + live-hold evaluation on `tools/call`. When `false`, `mw-proxy mcp` acts as an inert framing passthrough.
- `mcp_gateway.on_error`: `"deny"` (default, fail-closed) or `"allow"` for upstream spawn/connection/timeout failures.
- **Local & remote transports (`mcp_gateway.servers[].transport`):**
  - `"stdio"` (default): wraps a local child command (`command`, `env`, `env_refs`, `command_refs`).
  - `"streamable_http"`: connects to a remote MCP Streamable HTTP endpoint (`url`, optional `auth_ref` and `headers_refs`, SSRF/DNS-pinned egress, loopback opt-in via `allow_loopback`).
  - `"sse"`: connects to a legacy MCP HTTP+SSE endpoint (`url`, `auth_ref`, `headers_refs`, same SSRF and credential-protection boundaries).
- `mcp_gateway.servers[].env_refs` / `command_refs` / `auth_ref` / `headers_refs`: pass secrets via `SecretReference` (`{"kind": "environment", "name": "..."}` or `{"kind": "file", "path": "..."}`) without embedding literals in `config.json`.
- **Tool-Schema Pinning & Rug-Pull Drift Guard (`mcp_gateway.schema_pinning`):**
  - `mcp_gateway.schema_pinning.enabled` (default `true`): computes canonical sorted-key SHA-256 digests over each MCP tool's `{ name, description, inputSchema, outputSchema, annotations }` surface and stores pins in `<config_dir>/mcp-tool-pins.json` (`0600`, symlink-safe fail-closed lockfile). Manage pins via `mw-proxy mcp pins list`, `mw-proxy mcp pins approve <server> <tool|--all>`, and `mw-proxy mcp pins reset <server> <tool|--all>`.
  - `mcp_gateway.schema_pinning.mode`: `"tofu"` (default; auto-pins the first clean observation) or `"strict_lockfile"` (only pre-approved digests admitted).
  - `mcp_gateway.schema_pinning.on_drift`: `"block"` (default), `"ask"`, or `"warn"` when a tool schema drifts after pinning.
  - `mcp_gateway.schema_pinning.detect_http_session_drift` (default `true`): tracks mid-session `tools[]` digest drift on HTTP LLM requests (`/v1/chat/completions`, `/v1/messages`, `/v1/responses`), injecting an anti-injection preamble and emitting redacted `Flag` audit events without persisting raw descriptions or prompts.
  - `mcp_gateway.schema_pinning.max_pinned_tools` (default `4096`, range `1..=65536`): maximum pinned tool entries retained in the lockfile.
- **3-Provider Strict Schema Normalization & Prefix-Cache-Safe Lazy Tool Discovery (`mcp_gateway`):**
  - `mcp_gateway.strict_schema_normalize` (default `true`): auto-normalizes every surviving `tools/list` entry's `inputSchema` (after `tools_deny`, poisoning quarantine, and cryptographic schema pinning) so schemas simultaneously satisfy OpenAI Strict (`additionalProperties: false`, all properties in `required`, optional fields nullable via `anyOf`), Gemini `functionDeclarations` (scalar `type`, no empty `enum`, inlined local `$ref`), and Claude `input_schema`.
  - `mcp_gateway.max_eager_schema_tokens` (default `4096`, `>= 1`): approximate token-tax threshold (`bytes / 4`) above which `lazy_tools_mode: "auto"` collapses `tools/list` into the deterministic 2-tool surface `[search_tools, call_tool]`.
  - `mcp_gateway.lazy_tools_mode`: `"auto"` (default), `"eager"` (always return full normalized `tools/list`), or `"lazy"` (always expose `[search_tools, call_tool]`). `search_tools` queries the policy-filtered normalized catalog without mutating `tools/list`, and `call_tool` unwraps `{name, arguments}` before ModelWarden's kill switch, `tools_deny`, poisoning, schema pinning, DLP, heuristics, judge, and audit pipeline so real downstream tool names are always evaluated and audited.

---

### Run an offline MCP server in isolation on Linux

Ordinary `stdio` starts the configured command with the gateway user's access.
Choose `isolated_stdio` for a local server that can run offline. The gateway
starts it in a fresh Bubblewrap sandbox before it receives any tool calls.
This choice is per server. Existing entries keep their original behavior.

For a server distributed as a self-contained JavaScript bundle, install Node
and the reviewed bundle first. Add the following section to your JSON
configuration, using absolute source paths on the machine that starts the
gateway. Keep any other server entries you already have.

```json
{
  "mcp_gateway": {
    "enabled": true,
    "servers": [
      {
        "name": "local-notes",
        "transport": "isolated_stdio",
        "command": ["node", "/work/server.cjs"],
        "read_only_files": {
          "server.cjs": "/srv/notes/server.cjs",
          "docs/guide.txt": "/srv/notes/public/guide.txt"
        }
      }
    ]
  }
}
```

Set your MCP client's command to `mw-proxy` and its arguments to
`["mcp", "--config", "/path/to/config.json", "--server", "local-notes"]`.
Restart that client connection to apply changes or replace a file by rename.
A command override after `--` keeps the selected server's isolation. Without
`--server`, an explicit command uses the entry named `default`, if present.
Use the named form above to make the choice unambiguous.

- **Files.** Each key is a relative path under `/work`, the child's working
  directory. Each value selects one regular file for a read-only mount.
  Directories, symlinks in any path component, multiply linked files and
  parent traversal are rejected. The default map is empty. The child can
  read every byte of a granted file, including later in-place updates.
  Grant only the files needed. Keep secrets out of the bundle.
- **Runtime.** The child can read system executables and libraries and has a
  private process view, minimal devices and a fresh home under a 64 MiB
  temporary filesystem. Only explicitly configured `env` and `env_refs`
  entries cross into the sandbox. It sets `HOME`, `PATH` and `TMPDIR` itself.
  Its stderr is suppressed. Applications must use stdio for MCP. Dependency
  downloads, network APIs, host services and writes to shared files will fail.
- **Requirements.** The host needs Linux x86-64 or arm64, unprivileged user
  namespaces, seccomp, `openat2`, `close_range` with `CLOSE_RANGE_CLOEXEC`,
  and a trusted, root-owned, non-setuid Bubblewrap at `/usr/bin/bwrap` with
  `--ro-bind-fd`, `--disable-userns` and `--assert-userns-disabled` support.
  The Linux x86-64 check used Bubblewrap 0.11.1. A missing launcher or
  invalid file grant stops the launch. If the OS denies namespace or mount
  setup, or the server cannot start inside the sandbox, the client can see
  a transport error during initialization. The gateway never retries outside
  isolation. Check local OS policy if initialization fails, especially
  inside a container.
- **Scope.** The child uses separate user, PID, network, IPC, cgroup and
  hostname namespaces. A syscall filter blocks new network sockets and
  connections. The child still shares the kernel, and its stdio responses
  can contain sensitive or misleading content. This mode imposes no general
  CPU, memory or process quota and creates no separate host account.
  Keep gateway inspection enabled for tool policy and schema pinning.
  Disabling inspection leaves the selected child isolation in place.
  This mode covers local stdio children only. Remote servers and the calling
  agent are outside this boundary.

### Local Linux container option for other desktop hosts

Choose `container_stdio` to run a Linux server in a pinned local Docker
image. This also works as a development option on Linux. Native macOS
and Windows host qualification is pending. Keep the existing Linux
`isolated_stdio` option for hosts using Bubblewrap.

```json
{
  "name": "local-docs",
  "transport": "container_stdio",
  "container_image_id": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "command": ["/usr/bin/python3", "-I", "/work/server.py"],
  "read_only_files": {"server.py": "/srv/docs/server.py"}
}
```

Replace the example ID with the complete ID of an operator-reviewed
local Linux image. Install dependencies before launch. The gateway
uses the local Docker socket or Windows named pipe, never pulls images
and passes no host bind mounts or daemon socket to the guest. The
pinned image must supply a trusted `/usr/bin/python3` runtime. Use an
image without volumes or baked secrets. On Windows specify absolute
local file paths using JSON escaping. Targets below `/work` always use
forward slashes.

The fixed setup program creates read-only copies of explicitly mapped
files in a 64 MiB guest filesystem and drops its guest setup identity
before starting the server as UID and GID 65534. The private temporary
filesystem is also 64 MiB. The root filesystem is read-only. Only the
container's own loopback network remains. The guest monitor exits on
stdin hangup or server exit. The Docker daemon, the image and the host
operator remain trusted. A missing runtime or invalid setup stops
initialization. There is no retry as an ordinary local child.

### Optional host HTTPS requests

For one `isolated_stdio` or `container_stdio` server add a server property
such as `"https_origins": ["https://docs.example.test"]`. Omit the
property or leave the list empty for offline operation. Existing server
configurations retain their behavior. A grant belongs to one child for
its lifetime. End the gateway session to revoke its running grant.
Start a new session to pick up configuration changes.

A participating server can send the following JSON-RPC request on its
own stdio channel. The gateway handles this method locally and returns
the result to the server. It never forwards the request to the MCP client.

```json
{"jsonrpc":"2.0","id":"docs-1","method":"modelwarden/https/get","params":{"url":"https://docs.example.test/guide"}}
```

Only GET is supported. There is no general proxy, additional header,
cookie, client credential or automatic redirect support. Check the
returned HTTP `status` and decode `body_base64`. A refusal returns
JSON-RPC error `-32003`. Each child has one transfer at a time, at most
one new transfer per second, a 15-second deadline including DNS and a
1 MiB response limit checked while reading. Larger responses fail
without a partial result. The host checks every address, rejects
non-public or mixed answers and uses the selected addresses with the
original TLS name. The component log records the decision without the
request path, query string or body. A grant still lets the child transmit
information through a URL to that origin. Grant only the origins needed
by that server.

## DLP Escalation, Per-Binding Controls & Completion Guard

- `dlp.escalate_flag_to_judge` (default `false`): opt-in escalation of request-side `DlpAction::Flag` detections to the configured BYO Judge chain via a redacted synthetic review call before forwarding upstream.
- `route.<name>[].enabled` (default `true`): disable a route binding without deleting it. When a route has multiple bindings configured, Community Edition retains the single highest-priority **enabled** binding (or a single disabled binding returning HTTP 503 if all bindings are off).
- `proxy.prefer_native_thinking_on_failover` (default `false`): prefer healthy fallbacks supporting the exact requested thinking level on failover routes; isolated transient upstream failures without `Retry-After` can also recover after at most 5 seconds.
- **Session Execution Ledger & Completion Guard (`completion_guard`):**
  - `mw-proxy` records verified reads, edits and checks in a per-session ledger. It distinguishes direct owner instructions from quoted history and questions. A completed task's restrictions retire with the task. An explicit ongoing stop stays in force within its stated scope until the owner lifts it.
  - For proxied requests, send a stable, unique `x-modelwarden-session` value for each conversation. A pinned `/goal` then follows that conversation across incremental turns, model changes and restarts. A new `/goal` replaces it and `/goal cancel` clears it. Requests without an explicit session ID use a separate scope. Hook sessions have their own scope through `/v1/hooks/session-goal`.
  - Set `completion_guard.enabled: true` (opt-in, off by default) to gate end-of-turn `POST /v1/hooks/stop` calls against the execution ledger (`max_bounces` hard-capped at `1` per task, read-only turns bypass automatically, `judge_audit_enabled` enables an opt-in independent BYO Judge completion audit).
  - Set `completion_guard.emit_proxy_turn_receipts: true` (opt-in, default `false`) to emit redacted `ProofOfWorkReceipt` audit events on clean non-tool final HTTP turns without modifying response bytes; active `file_leases` are always released on non-tool final turns regardless of this flag.
  - **Sentinel Output-Deception & Covert-Backdoor Auditor (`completion_guard.sentinel_auditor`):** Opt-in (`enabled: false` by default) auditor for `POST /v1/hooks/stop` and `mw-ext-completion-guard`. Supports `mode: "deterministic"` (default; catches deceptive test/verification claims contradicting the proxy-verified ledger plus covert weakening such as `#[allow(unsafe_code)]`, disabled TLS verification, hardcoded bypass flags, `curl | sh`, and disabled security checks), `"dual"` (adds a bounded redacted OpenAI-compatible sidecar call to `endpoint` / `model` within `timeout_ms` with `fail_open_on_transport_error`), or `"off"`. Strictly honors read-only turn bypass and `HARD_MAX_BOUNCES_PER_TASK = 1`.
  - Or attach the out-of-process [`mw-ext-completion-guard`](extending-modelwarden.md) binary as a `stop_evaluate` extension hook.
- **Path-Scoped JIT ADR Governance & Wrapper Unwrapping (`heuristics`):**
  - `heuristics.adr_governance` (default `true`): scans bounded YAML-frontmatter Markdown rules under `docs/chochin/adr/`, `.agents/rules/`, and `.claude/rules/` (rejecting symlinks and traversal). Reading a governed path attaches a one-line JIT ADR `notice` once per `(session_id, adr_id, sha256)`; attempting a cold edit on an unread governed path pauses once with the matching ADR path(s) and rule summaries, allowing the informed retry.
  - Transparent CLI wrappers (`rtk`, `tkr`/tokrim, `env`, `sudo`, `timeout`, `xargs`, etc.) are unwrapped up to bounded prefix depth so the real inner command is evaluated by `mw-core` heuristics and fails closed on unknown options or excessive nesting.
- **Virtual Context (`virtual_context`):**
  - `virtual_context.empty_result_wrapping` (default `true`): wraps silent empty tool outputs (`""`, whitespace, `[]`, `{}`) across OpenAI Chat, OpenAI Responses, Anthropic Messages, and Gemini into `[EMPTY_RESULT: tool returned empty output (0 bytes)]` while leaving non-empty turns untouched.
  - `virtual_context.paging_enabled` (default `true`): pages cold bulky tool outputs (older than `hot_recent_turns: 6` and at least `min_evict_chars: 4096`) to session-isolated private `0600` observation files when cloud prompt-cache break-even (`remaining_turns_estimate: 8.0`, `cache_read_weight: 0.1`, `cache_write_weight: 1.25`) or local fixed-KV high-water (`local_kv_high_water_tokens: 120000`) triggers, keeping previously issued warm-prefix stubs byte-exact across turns and enforcing per-session `ttl_secs` (`86400`) and `max_session_bytes` (`64 MiB`).
- **Computer-Use Observation & Reconcile Guards (`computer_use`):**
  - `computer_use.stale_observation_guard` (default `true`): blocks mutating GUI actions (`click`, `type`, `keypress`) whose `expected_observation_hash` mismatches the latest screenshot hash or that follow a page-changing navigation without a fresh screenshot (`computer_use:stale_observation`).
  - `computer_use.uncertain_delivery_reconcile_guard` (default `true`): blocks blind identical replays after an uncertain/timed-out GUI action outcome until a fresh Passive screenshot reconciles current screen state (`computer_use:uncertain_delivery_reconcile`).
- **Shell AST Breakdown (`heuristics.ast_breakdown`):**
  - `heuristics.ast_breakdown.enabled` (default `true`): attaches bounded, redacted per-part shell AST breakdowns (command heads, pipeline/subshell structure, and per-part hazards) to non-Allow audit events and local CLI approvals (`mw-proxy approvals list`, text and `--json`).
- **Prompt Caching & Tool-Order Stabilization (`prompt_caching`):**
  - `prompt_caching.enabled` (default `false`), `min_token_threshold` (default `1024`), `ttl` (default `"5m"`, or `"1h"`), and `defer_to_client` (default `true`): injects block-level `cache_control` breakpoints on native Anthropic Messages requests (never on Bedrock endpoints). When `ttl` is `"1h"` and `defer_to_client` is `false`, trailing proxy breakpoints clamp down to `"5m"` whenever an earlier client marker uses `"5m"` or omits `ttl`.
  - `prompt_caching.stabilize_tool_order` (default `false`): stably sorts `tools[]` by canonical tool name across Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses requests before cache breakpoint placement to preserve prompt-cache prefixes across turns.
- **Historical Model Pricing (`pricing.models[].effective_from`):**
  - Optional `YYYY-MM-DD` (UTC midnight) or RFC3339 timestamp boundary on `pricing.models[]` entries so usage records resolve against the rate active at their recorded timestamp.
- **Estimated Cost Response Header (`proxy.expose_cost_headers`):**
  - Default `false`. When `true`, attaches `X-ModelWarden-Estimated-Cost-Usd` (formatted to 6 decimal places) on buffered and SSE proxied responses whenever token usage and configured/default pricing produce a non-negative finite cost estimate.
- **Cross-Harness Concurrent File-Edit Leases (`file_leases`):**
  - Coordinates simultaneous file edits across active sessions/harnesses tracked by `x-modelwarden-session` or hook `session_id`: `file_leases.mode` supports `"off"`, `"warn"` (default; attaches `x-modelwarden-file-lease-warning` without blocking), `"ask"`, or `"deny"`, with `file_leases.ttl_secs` (default `120`, bounded `1..=86400`). Calling `POST /v1/hooks/stop` releases active leases held by that session.
- **Per-Session Approval & Ask-Rate Ceilings (`approvals.max_approvals_per_session`, `approvals.max_asks_per_session_per_minute`):**
  - Both default to `0` (unlimited). When non-zero, rejects new approvals after a session reaches its granted-approval cap or exceeds the rolling 60-second `Ask` prompt budget across hook, MCP, buffered-hold, and streaming approval gates.
- **Verified Tool Supply-Chain & Capability Pinning (`tool_supply_chain`):**
  - Available on all tiers (including Community Edition). Verifies configured CLI wrappers (`tkr`, `rtk`, etc.) and MCP server executables via local `O_NOFOLLOW` opened-fd SHA-256 against an offline Ed25519-signed attestation catalog (`tool_supply_chain.catalog_url`, default `https://modelwarden.ai/api/v1/tool-catalog`; custom mirrors such as `https://catalog.example.test/api/v1/tool-catalog` or air-gapped `--file` bundles are supported).
  - Catalog bundles are verified with a dedicated offline Ed25519 key (`mw-tool-catalog-2026-01`), hash-chained checkpoints, and a persisted monotonic anti-rollback floor (`tool-supply-state.json`).
  - Public open-source tools pin an upstream `repo` + `channel` (`github_release`, `npm`, `pypi`, `homebrew`, `crates_io`, `go_install`, `any_attested`) and enforce capability bitmask defaults (`default_blocked_capabilities_mask: 1089` = `logs_raw_commands | reads_credential_stores | provenance_mismatch`). Private / self-managed tools require explicit `acknowledged_self_managed: true` plus `locked_paths` to prevent `PATH` shadowing. Manage rules via `mw-proxy tools <status|sync|search|verify|add-public|ack-private|pin-local|remove>`.

---

## TLS & Hybrid Post-Quantum Key Exchange (`proxy.tls`)

ModelWarden builds exclusively on pure-Rust `rustls` (`ring` + `fips203`), with **zero OpenSSL** and **zero RSA key exchange**.

- `proxy.tls.enabled` (default `false`): Enable inbound HTTPS on the loopback listener using `cert_path` and `key_path` (PEM-encoded ECDSA P-256 or Ed25519 certificates recommended).
- `proxy.tls.post_quantum_key_exchange` (default `true`): Prefer **hybrid FIPS 203 ML-KEM-768** (`X25519MLKEM768`, `0x11EC`, per `draft-ietf-tls-ecdhe-mlkem`) TLS 1.3 key exchange (with automatic classical `X25519` / `SECP256R1` / `SECP384R1` fallback for peers that do not yet support hybrid ML-KEM-768) across both inbound HTTPS and outbound provider/OAuth/catalog HTTPS connections.
  - **Security warning:** Setting `proxy.tls.post_quantum_key_exchange` to `false` lowers transport security to classical ECDHE only and removes protection against harvest-now-decrypt-later attacks. Only disable it if a strict corporate network middlebox drops hybrid post-quantum TLS 1.3 ClientHellos. When `false`, `mw-proxy` logs an explicit startup warning (`WARNING: post-quantum TLS key exchange (FIPS 203 ML-KEM-768) is disabled...`).
  - Changes to `proxy.tls.*` take effect after restarting `mw-proxy`.

---

## Community Edition Runtime Scope

- **Loopback only:** `proxy.host` (and `--host`) must be `127.0.0.1`, `::1`, or `localhost`.
- **Single upstream per route:** Community Edition retains the single highest-priority enabled upstream binding per route key (or a single disabled binding if all are disabled).
- **Single-slot BYO judge:** Supports customizable global `judge.system_prompt` and `judge.custom_instructions` (per-slot overrides are commercial Pro/Enterprise), fixed default thresholds (`/thresholds` cannot be overridden), and 1 concurrent judge call.
- **Local interactive approvals & opt-in buffered holds:** Pending `Ask` decisions are inspected and resolved locally via CLI (`mw-proxy approvals list`, `mw-proxy approve <token>`, `mw-proxy deny <token>`), including opt-in synchronous buffered holds (`approvals.buffered_hold_enabled`), and fail closed to `Deny` on TTL expiry or when `approvals.mode` is `"off"`. Out-of-band remote approval push channels (`approvals.push_channels`, Slack interactive callbacks), `approval_notifier` extension hooks + signed HMAC-SHA256 decision callbacks, and Owner Standing Grants live in Commercial Pro/Enterprise at [modelwarden.ai](https://modelwarden.ai) and are stripped in Community Edition.
- **Basic DLP, evidence chain & built-in alerts:** Request-side secret/prompt-injection DLP (including opt-in `dlp.escalate_flag_to_judge`), bounded baseline hash-chained evidence (`audit_chain_evidence.jsonl`) + in-memory live audit events, and built-in alert rules (`Email` / `Webhook` delivery channels may be toggled); outbound response blocking (`dlp.block_outbound_responses`), egress tool-result scanning, persistent daily JSONL audit history (`audit.persist_enabled`), Session Replay/Traces, and external log drains require Commercial Pro/Enterprise.
- **Single-node proxy (multi-proxy HA & peer sync are Pro/Enterprise):** Multi-proxy HA failover, load balancing (`mw-proxy ha`), and cert-pinned peer cluster sync (`proxy.peer_cluster`) are commercial Professional & Enterprise capabilities requiring **one unique paid license per clustered proxy node (`N` proxies = `N` unique paid licenses)** ([pricing](https://modelwarden.ai/pricing)). Community Edition parses portable `config.json` files containing `proxy.peer_cluster` blocks without schema errors, strips runtime peer clustering (`enabled: false`, empty `peers`, `sync_topology: "off"`, `auto_publish_client_discovery: false`), fails closed with `403 license_required_for_peer_cluster` on `/v1/peers/*`, emits `"cluster_eligible": false` on `GET /health`, and refuses `mw-proxy ha`.

---

## Stopping traffic & repairing permissions

- **Kill switch:** Create the `kill_switch.sentinel_path` file (must name a file path; directory paths are rejected before saving or reloading), set `"kill_switch": { "active": true }`, or on Linux/macOS send `kill -USR1 <pid>` (`kill -USR2 <pid>` clears).
- **Repair historical permissions:** Stop `mw-proxy`, then run:

```sh
mw-proxy --config /path/to/config.json storage migrate --plan
mw-proxy --config /path/to/config.json storage migrate --apply
```
