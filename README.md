# ModelWarden Proxy — Community Edition (`0.2.0`)

Coding agents run shell commands, edit config files, and invoke MCP tools faster than anyone can review them. Relying on the model's system prompt or an in-harness confirmation box puts the safety check inside the same process you are trying to constrain.

**ModelWarden Community Edition** moves that boundary outside the agent. It is a fast, headless, **harness- and model-agnostic** local safety proxy for Linux and macOS (Apple Silicon and Intel). It does not matter which coding agent you use, which model backend it talks to, or how many agents you run in parallel — one proxy enforces the same inspection, secret redaction, and fail-closed boundary across all of them.

No license key, no telemetry, no web server — just one Rust binary and a local JSON file.

## How a tool call is checked

Traffic reaches `mw-proxy` in whichever way your agent works:

- **Model proxy (HTTP / SSE / WebSocket):** Sits in front of OpenAI Chat Completions, OpenAI Responses, Anthropic Messages, Google Gemini, or local runtimes like Ollama. Streamed tool calls are buffered and verified before the client ever sees them.
- **Hook gateway (`POST /v1/hooks/tool-call`):** For coding CLIs that talk directly to their own backend. Ready-to-use plugins for Antigravity, Claude Code, Codex CLI, OpenCode, Pi, Mistral Vibe, and ZCode live under `modelwarden/plugins/`.
- **MCP stdio gateway (`mw-proxy mcp -- <cmd>`):** Wraps any local stdio MCP server and inspects `tools/call` frames in flight.

Everything runs through one pipeline. First, a deterministic shell and Python parser (`mw-core`) unwraps wrappers like `env`, `sudo`, `timeout`, `xargs`, and `nohup`, catches obfuscation and sensitive paths, and emits `Allow`, `Flag`, or `Block` in microseconds. When a call is flagged and you have configured a bring-your-own (BYO) judge model, `mw-proxy` inspects any referenced local scripts read-only through `mw-wrapper`, masks literal secrets before they leave the machine, and asks the judge for a verdict. Because Community Edition is headless, any `Ask` verdict fails closed to `Deny`. Every decision is written to a redacted, hash-chained audit log.

For crate boundaries and data flow, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Post-quantum TLS, zero OpenSSL

All TLS 1.3 connections — both inbound HTTPS (when enabled) and outbound provider requests — run on pure-Rust `rustls` (`ring` + `fips203`) with **FIPS 203 ML-KEM-768** hybrid post-quantum key exchange (`X25519MLKEM768`) enabled by default. There is no `libssl-dev`, CMake, or NASM in the build chain, so it compiles cleanly on Debian/Ubuntu, Fedora, and Apple Silicon out of the box. If a strict corporate middlebox chokes on hybrid handshakes, `proxy.tls.post_quantum_key_exchange` lets you opt out with an explicit reduced-security warning at startup.

## What is in Community Edition

Community Edition gives you the full local safety engine, all seven host plugins, and the complete source for auditing under Sentry's Functional Source License 1.1 ([FSL-1.1-ALv2](LICENSE.md), which converts to Apache 2.0 after two years).

It is intentionally scoped to single-host local use (`free_config.rs`): loopback listeners only (`127.0.0.1` / `::1` / `localhost`), one upstream provider per route, a single-slot BYO judge using the built-in constitution, headless fail-closed verdicts, built-in alert rules, and redacted hash-chained logs on disk. Prebuilt native **Windows x64** binaries, signed installers, the web dashboard and interactive approval UI, remote `wss://` wrapper peers, multi-provider failover, custom judge prompts, and persistent audit/trace history live in the commercial editions at [modelwarden.ai](https://modelwarden.ai).

## Build and run in a minute

You need **Rust 1.95.0** plus a C toolchain (`build-essential` on Debian/Ubuntu, `gcc make` on Fedora/RHEL, or `xcode-select --install` on macOS). No OpenSSL headers or Homebrew packages are required.

```sh
cd modelwarden
cargo build --locked --release -p mw-proxy --bin mw-proxy
```

The binary lands at `modelwarden/target/release/mw-proxy` (or run `cargo install --locked --path crates/proxy --bin mw-proxy`).

Create an owner-only config file (`chmod 600` is enforced). Default discovery uses `${XDG_CONFIG_HOME:-~/.config}/modelwarden/config.json` on Linux and `~/Library/Application Support/modelwarden/config.json` on macOS, or pass `--config` explicitly:

```sh
mkdir -p ~/.config/modelwarden && chmod 700 ~/.config/modelwarden
cat > ~/.config/modelwarden/config.json <<'EOF'
{
  "version": "1",
  "enabled": true,
  "heuristics_only": true,
  "api_key": "replace-with-a-random-local-token",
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
        "endpoint": "https://api.openai.com/v1",
        "api_key": "${OPENAI_API_KEY}",
        "format": "openai",
        "priority": 1
      }
    ]
  },
  "judge": {
    "provider_chain": []
  }
}
EOF
chmod 600 ~/.config/modelwarden/config.json
```

The top-level `api_key` authenticates your local client to `mw-proxy`; each route's `api_key` is your upstream provider key, forwarded only to that provider. To turn on the BYO LLM judge, flip `"heuristics_only": false` and add an entry to `judge.provider_chain`:

```json
"judge": {
  "provider_chain": [
    {
      "model": "gpt-4o-mini",
      "endpoint": "https://api.openai.com/v1",
      "api_key": "${OPENAI_API_KEY}",
      "format": "openai"
    }
  ]
}
```

Start the proxy and check `/health`:

```sh
./modelwarden/target/release/mw-proxy --config ~/.config/modelwarden/config.json
curl -s http://127.0.0.1:3758/health
```

Point any OpenAI-compatible client at `http://127.0.0.1:3758/v1` with your top-level `api_key`. Config edits hot-reload automatically (listener host, port, and TLS changes require a restart). Other useful entry points: `mw-proxy --init`, `mw-proxy --tui`, `mw-proxy mcp -- <cmd>`, and `mw-proxy --check-allocation "<cmd>"`.

## Connect any coding agent (or many at once)

ModelWarden is harness-agnostic: run one CLI or mix several agents at the same time behind the same `127.0.0.1:3758` proxy. Ready-to-use host plugins ship under `modelwarden/plugins/` and fail closed if the proxy is unreachable:

| Agent | Directory | Setup |
| --- | --- | --- |
| Antigravity | `modelwarden/plugins/agy_plugin/` | [README](modelwarden/plugins/agy_plugin/README.md) |
| Claude Code | `modelwarden/plugins/claude_code_plugin/` | [README](modelwarden/plugins/claude_code_plugin/README.md) |
| OpenAI Codex CLI | `modelwarden/plugins/codex_plugin/` | [README](modelwarden/plugins/codex_plugin/README.md) |
| OpenCode (1 & 2) | `modelwarden/plugins/opencode_plugin/` | [README](modelwarden/plugins/opencode_plugin/README.md) |
| Pi | `modelwarden/plugins/pi_plugin/` | [README](modelwarden/plugins/pi_plugin/README.md) |
| Mistral Vibe | `modelwarden/plugins/vibe_plugin/` | [README](modelwarden/plugins/vibe_plugin/README.md) |
| ZCode | `modelwarden/plugins/zcode_plugin/` | [README](modelwarden/plugins/zcode_plugin/README.md) |

**Using another agent or a custom harness?** You do not need a built-in plugin:

- **Model proxy (zero code):** Point any OpenAI-, Anthropic-, Gemini-, or Ollama-compatible agent at `http://127.0.0.1:3758` (`OPENAI_BASE_URL`, `ANTHROPIC_BASE_URL`, etc.) and `mw-proxy` inspects every streamed tool call automatically.
- **MCP wrapper (zero code):** Prefix any local stdio MCP server with `mw-proxy mcp -- <server-cmd>` to guard every `tools/call` before it executes.
- **Custom hook plugin (~50 lines):** Send tool calls to `POST /v1/hooks/tool-call` using the [Host Plugin API (`v1`)](docs/plugin-api.md) and the zero-dependency [minimal starter plugin](examples/minimal-host-plugin/).

## Verification & deeper docs

To run the full Rust and plugin test suites locally (requires `mkfifo`, `git` with `--ref-format=reftable`, Node.js 22+, and Python 3.10+):

```sh
cd modelwarden
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=2
```

- [Configuration reference](docs/configuration.md) — routing, TLS / PQC opt-out, judge settings, and alerts
- [Wrapper file inspection & TLS](docs/wrapper-file-access.md) — how read-only script inspection and key exchange work
- [Host Plugin API (`v1`)](docs/plugin-api.md) & [minimal starter plugin](examples/minimal-host-plugin/) — wire any custom agent to `/v1/hooks/tool-call`
- [Out-of-process extensions RFC](docs/extending-modelwarden.md) — planned server-side extension seams

## Security & license

- Private security reports: `security@modelwarden.ai` ([SECURITY.md](SECURITY.md))
- License: [FSL-1.1-ALv2](LICENSE.md) · Third-party notices: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- Commercial editions & prebuilt Windows x64 binaries: [modelwarden.ai](https://modelwarden.ai)
