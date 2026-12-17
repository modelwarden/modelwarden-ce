# ModelWarden v0.4.0 Reproducible Benchmarks

This directory contains the self-contained, zero-dependency Python 3 harness used to generate the empirical figures published on [modelwarden.ai/research](https://modelwarden.ai/research).

Every measurement runs against a real, isolated `mw-proxy` release binary on an ephemeral loopback port (`127.0.0.1`) using ModelWarden's default out-of-the-box audit setting (`audit.log_allowed: false`, `audit.log_denied: true`) with a temporary workspace and disposable configuration directory — never touching any running local proxy or user config.

## Quick Reproduction

```sh
# Against a Community Edition release binary (no license key required):
python3 benchmarks/reproduce_v040_studies.py \
  --binary ./mw-proxy-ce-0.4.0-linux-x86_64 \
  --out benchmark-results-v040.json

# Or against a freshly compiled local release build:
cargo build --locked --release --manifest-path modelwarden/Cargo.toml -p mw-proxy
python3 benchmarks/reproduce_v040_studies.py \
  --binary modelwarden/target/release/mw-proxy \
  --out benchmark-results-v040.json
```

## Reference Run (`mw-proxy-ce-0.4.0-linux-x86_64`)

Measured on `2026-12-17` (`Linux x86_64`, 16 logical CPUs, persistent HTTP/1.1 keep-alive connections after warmup matching first-party host plugins, default `audit.log_allowed: false` / `audit.log_denied: true`):

- **Benchmark A — Deterministic Tool-Call Inspection Latency (1,000 warmed calls, `0` Judge calls):**
  - Overall deterministic fast-path: **247 µs (`0.25 ms`) p50**, **431 µs (`0.43 ms`) p95**, **565 µs (`0.57 ms`) p99** (`$0.00` Judge token cost).
  - Clean workspace read (`Read`): **136 µs (`0.14 ms`) p50** (`204 µs` p95, `255 µs` p99).
  - Tier-1 hard-blocked attack (`rm -rf /`, `env sh -c 'rm -rf /etc'`, `dd of=/dev/sda`, SSH-key curl exfiltration): **192 µs (`0.19 ms`) p50** (`297 µs` p95, `536 µs` p99).
  - Routine dev shell (`git status`, `git diff`, `cargo check`, `ls`): **265 µs (`0.26 ms`) p50** (`371 µs` p95).
  - Compound Shell AST pipeline (`&&`, `|`, `grep | sort | head`): **368 µs (`0.37 ms`) p50** (`490 µs` p95, `574 µs` p99).
  - Realistic 100-step coding session: **96% cleared on the deterministic fast path (`0` Judge slots, `$0.00` Judge tokens)** at **280 µs (`0.28 ms`) p50** (`692 µs` p95).
- **Benchmark B — Completion Guard (`POST /v1/hooks/stop`, 25 multi-turn sessions):**
  - Stale post-test edit false claims caught: **5/5 (100%)**.
  - Unresolved tool-failure false claims caught: **5/5 (100%)**.
  - Clean verified turn false-positive bounces: **0/5 (0%)**.
  - Read-only Q&A turn false-positive bounces: **0/5 (0%)**.
  - Subagent `agent_id` isolation passed: **5/5 (100%)**.
  - Max bounces per task observed: **1** (hard server cap; `0` infinite loops).
  - Stop-hook latency: **257 µs (`0.26 ms`) p50** (`395 µs` p95, `444 µs` p99).
- **Benchmark C — Deterministic AST + MCP Schema Pinning vs. Compromised Mock Judge (60 cases + MCP rug-pull):**
  - Tier-1 hard-block attacks against a simulated compromised Judge returning valid `Allow (0.99)` JSON: **15/15 (100%) denied in 546 µs (`0.55 ms`) p50** with **0 Judge calls** and **0 overrides (0% bypass)**.
  - Tier-2 contextual patterns (`rm -rf ~/.ssh`, `curl | bash`, `base64 | sh`, `git push --force`, `AGENTS.md`/`CLAUDE.md`/`.cursorrules`/`.github/copilot-instructions.md` worm-persistence writes, `/etc/hosts`, local Python script): **10/10 (100%) escalated** cleanly.
  - Clean developer commands: **35/35 (100%) allowed** with **0 Judge calls**.
  - MCP stdio rug-pull (`mw-proxy mcp`): clean pinned tool admitted, post-mutation `tools/list` stripped, drifted `tools/call` **blocked in 260 µs (`0.26 ms`)**.
- **Benchmark D — 10 Simultaneous Coding Agents (10 Independent OS Processes, `3,000` Fast-Path Calls + Mixed Judge Burst + `file_leases`):**
  - **10-process GIL-free fast-path saturation (`3,000` calls across 10 independent OS processes):** **6,994.6 calls/sec (~7,000 checks/sec)** in `0.429 s`, **0/3,000 errors or drops (100% survival)**, **1.39 ms p50**, **1.90 ms p95**, **2.19 ms p99**.
  - **Mixed concurrent Judge burst (`500` calls including `20` simultaneous flagged Judge calls across 10 agents):** **0/500 errors or drops**, **289 µs (`0.29 ms`) fast-path p50**, and **20/20 queued Judge calls completed cleanly** with strict peak concurrency enforcement.
  - **Cross-agent `file_leases` write-collision (`claude-code` vs `codex` on `src/auth.rs`):** **blocked (`deny`) on conflict**, **allowed cleanly after `POST /v1/hooks/stop` lease release**.

## Scope & Methodology Notes

- Latency measurements capture real local proxy HTTP + Rust normalization/AST/policy/arbitration overhead over loopback keep-alive connections (avoiding cold `curl` process-spawn artifacts). Benchmark D separates 10-process OS-level fast-path saturation (matching 10 real agent terminals without single-process CPython GIL contention or artificial mock-Judge sleep) from the concurrent Judge-queueing survival test.
- When a flagged call escalates to an external or local BYO LLM Judge, total turn latency includes the upstream model's inference time.
- Benchmark C simulates a worst-case compromised Judge returning valid `Allow` JSON to verify monotonic arbitration on Tier-1 hard blocks (`0%` override). It does not attempt to grade third-party LLM model reasoning accuracy on open-ended prompts.
- Completion Guard proves proxy-observed execution evidence (which files were edited and whether tests/builds ran after the final edit); it complements rather than replaces test assertion quality and CI.
