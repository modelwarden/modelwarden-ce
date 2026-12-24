# ModelWarden Community Edition — Security Framework Coverage

> **Scope & Non-Claim Notice:** This document maps shipped capabilities in **ModelWarden Community Edition** (`mw-proxy` / `mw-core` / `mw-wrapper` / `mw-ext-completion-guard`; all `crates/...` paths below are relative to `modelwarden/`) to public AI and application security frameworks. It is an engineering reference grounded in inspected source modules, **not** an independent audit, compliance attestation, or certification under OWASP, MITRE ATLAS, MITRE ATT&CK, NIST AI RMF, SOC 2, ISO/IEC 27001, or FIPS 140-3 CMVP:
>
> - `[COVERED]` — Primary technical control enforced directly by shipped Community Edition runtime code.
> - `[PARTIAL]` — Supporting or configuration/host-dependent technical control, or a domain where commercial/external capabilities remain out of CE scope.
> - `[DEFERRED]` — Out-of-scope or unshipped capability not enforced by current runtime code.

---

## 1. Threat Landscape & Architectural Non-Goals

System prompts only constrain cooperative models. ModelWarden is built for autonomous AI coding agents exposed to untrusted repositories, prompt-injected tool outputs, MCP servers, or multi-step tool chains that bypass prompt instructions. It operates outside the agent as a local loopback L7 safety and observability proxy (`127.0.0.1:3758` by default) and out-of-process hook/MCP gateway (`Normalize -> Heuristics -> Arbitrate -> Audit`).

### Explicit Non-Goals (OS & Infrastructure Boundaries)

ModelWarden Community Edition is a **local policy proxy and inspection gateway**, not an OS kernel sandbox, container runtime, or enterprise IAM product:

- **Process isolation.** HTTP and hook policies inspect traffic. Ordinary MCP stdio servers inherit the OS user’s access. The optional [Linux offline transport](configuration.md#run-an-offline-mcp-server-in-isolation-on-linux) isolates selected local MCP children with Bubblewrap and seccomp. The calling agent, remote services, and programs outside that launcher still need their own OS protections.
- **No FIPS 140-3 CMVP validation:** Hybrid post-quantum TLS uses pure `rustls` with hybrid `FIPS 203 ML-KEM-768` (`X25519MLKEM768`) key exchange and classical ECDHE fallback (`zero RSA`, zero OpenSSL runtime dependency); this names the algorithm parameter, not a FIPS CMVP-validated module.
- **No model weight governance:** Evaluates inference-time prompts, tool calls, schemas, and tool results; does not audit upstream model training provenance.
- **No bypass without proxy routing:** Coverage for a given tool call requires the host harness/plugin, MCP stdio wrapper (`mw-proxy mcp --`), HTTP proxy route, or hook gateway to route calls through `mw-proxy`.
- **Headless CE scope:** Persistent daily audit history (`audit.persist_enabled`), outbound response DLP blocking/redaction, out-of-band push approval channels, Owner Standing Grants, multi-binding failover, and the embedded Web Dashboard live in Commercial Pro/Enterprise at [modelwarden.ai](https://modelwarden.ai) and are not part of Community Edition.

---

## 2. Coverage Summary Heatmap

| Framework / Domain | Overall Posture | Strongest Shipped CE Areas | Key Gaps / Partial Boundaries |
| --- | --- | --- | --- |
| **OWASP Top 10 for LLM Apps (2025)** | `[PARTIAL]` | LLM01 (tool-def & indirect injection checks), LLM02 (request DLP + redaction), LLM06 (normalizer + heuristics + arbitration + local approvals/ceilings + file leases), LLM10 (concurrency, loop & ceiling caps) | LLM03 (no upstream model weight verification or binary release-attestation CLI in CE), LLM04/LLM08 (no vector-DB tenant ACLs), LLM09 (judge & completion guard do not verify general world facts) |
| **NIST AI RMF 1.0** | `[PARTIAL]` | MEASURE & MANAGE runtime controls (policy modes, kill switch, circuit breaker, baseline hash-chained audit evidence, `doctor --security` posture checks) | GOVERN & MAP organizational/legal/impact assessments live with the operator organization; CE audit logs do not persist daily history to disk |
| **MITRE ATLAS & ATT&CK Analogy** | `[PARTIAL]` | 11 `ToolCallCategory` variants, `default_patterns()` (`recon_to_exfil`, `recon_to_persist`, `network_to_shell`), fail-closed `Uninspected` handling | Proxy-level behavioral/tool-chain analogy only; not host EDR telemetry |

---

## 3. OWASP Top 10 for LLM Applications (2025)

| ID & Risk | Status | Shipped CE Technical Controls | Primary Code References | Honest Scope / Gap Notes |
| --- | --- | --- | --- | --- |
| **LLM01:2025 Prompt Injection** | `[PARTIAL]` | Scans outgoing requests (enabled out of the box by `--init` with `dlp.enabled: true`, `prompt_injection: flag`) and MCP `tools/list`, `resources/list`, and `prompts/list` definitions for hidden instructions, zero-width/bidi/Unicode-tag characters (`strip_suspicious_invisible_and_bidi`), and poisoning signatures (`mcp_poisoning_rules`); strips hidden/denied MCP tools; `post_tool_result` extension seam scans tool outputs when attached. | `crates/proxy/src/tool_def_inspect.rs`, `crates/core/src/dlp.rs`, `crates/core/src/command_normalizer.rs`, `crates/proxy/src/mcp_gateway/gate.rs`, `crates/proxy/src/extensions/post_tool.rs` | Prompt injection cannot be prevented with 100% certainty at token boundaries; deterministic blocking triggers when injected text produces policy-violating tool arguments. |
| **LLM02:2025 Sensitive Information Disclosure** | `[COVERED]` | Outbound request DLP scanning (`secrets`, `prompt_injection`, custom patterns; starter `--init` configs enable `dlp.enabled: true` with non-breaking `secrets: flag`, `prompt_injection: flag`, `pii: off`, plus opt-in `dlp.escalate_flag_to_judge`); secret redaction in audit events, judge prompts (`mask_judged_text`, PEM/private-key masking), and extension IPC (`redact_ipc_text`); output leakage inspection (`OutputLeakageDetector`). | `crates/core/src/dlp.rs`, `crates/core/src/redaction.rs`, `crates/core/src/private_key_block.rs`, `crates/core/src/judge_mask.rs`, `crates/proxy/src/dlp_inspect.rs`, `crates/proxy/src/output_leakage.rs`, `crates/proxy/src/extensions/redact.rs` | Pattern-based detection can miss bespoke secret formats not covered by built-in or operator-configured rules; starter `Flag` actions log/escalate rather than mutating bodies, and CE strips outbound response blocking and PII DLP rules. |
| **LLM03:2025 Supply Chain** | `[PARTIAL]` | Pure-Rust `rustls` TLS stack (`ring` + `fips203`, zero OpenSSL runtime); MCP child process isolation (`mcp_gateway`) and `tools_deny` schema gating; strict startup validation rejecting insecure non-loopback CE listener hosts and symlinked secret files. | `crates/core/src/tls.rs`, `crates/proxy/src/mcp_gateway/gate.rs`, `crates/core/src/sensitive_file.rs`, `crates/proxy/src/free_config.rs` | Does not verify third-party model weights, upstream provider artifacts, or host plugin checksums automatically. |
| **LLM04:2025 Data and Model Poisoning** | `[PARTIAL]` | Blocks untrusted MCP/tool catalog metadata poisoning from entering model context (`ToolDefInspector`); local judge learning stores are separate and operator-governed rather than modifying upstream weights. | `crates/proxy/src/tool_def_inspect.rs`, `crates/proxy/src/mcp_gateway/`, `crates/core/src/judge_learning.rs` | Training-corpus poisoning and external vector DB corruption are out of scope outside runtime `post_tool_result` extension hooks. |
| **LLM05:2025 Improper Output Handling** | `[COVERED]` | Holds tool calls via per-tool stream buffering until `Arbitrator::arbitrate` returns `allow`, `ask`, or `deny` while streaming plain text; Command Normalizer + AST parser (`command_ast`) decode shell obfuscation and heredocs before heuristics/judge; inspects output leakage. | `crates/core/src/arbitration.rs`, `crates/core/src/command_normalizer.rs`, `crates/core/src/command_ast.rs`, `crates/core/src/heuristic.rs`, `crates/proxy/src/streaming.rs`, `crates/proxy/src/output_leakage.rs` | Covers structured tool calls, hook payloads, and configured output leakage rules; SQL/HTML escaping in downstream consumer apps remains caller responsibility. |
| **LLM06:2025 Excessive Agency** | `[COVERED]` | Intercepts risky tool calls (`allow`/`ask`/`deny`), enforces `ToolAccessPolicy` (`tool_access` allow/ask/deny rules), MCP `tools_deny`, graduated `self_protection`, local CLI & buffered `ask` approvals (fail-closed on TTL expiry or `approvals.mode: "off"`), per-session approval and rolling 60s ask-rate ceilings (`max_approvals_per_session`, `max_asks_per_session_per_minute`), cross-harness concurrent file-edit leases (`FileLeaseStore`: `off`/`warn`/`ask`/`deny`), and `KillSwitchState`. | `crates/core/src/tool_access.rs`, `crates/core/src/config/tool_access.rs`, `crates/core/src/self_protection.rs`, `crates/core/src/approvals.rs`, `crates/core/src/file_leases.rs`, `crates/core/src/kill_switch.rs`, `crates/proxy/src/approvals/` | Requires traffic/hooks/MCP to flow through `mw-proxy`; broad allowed shells remain subject to operator profile strictness. Remote approval channels and Standing Grants are Pro/Enterprise features. |
| **LLM07:2025 System Prompt Leakage** | `[PARTIAL]` | Separates `judge_constitution`, isolates proxy/provider credentials from upstream payloads via `api_key_ref`, and guards against credential or judge prompt disclosure (`OutputLeakageDetector`, `sensitive_file`). | `crates/core/src/judge_constitution.rs`, `crates/core/src/sensitive_file.rs`, `crates/proxy/src/output_leakage.rs`, `crates/proxy/src/provider_auth.rs` | Cannot prevent a model from summarizing plain assistant instructions if no secret/leakage rule matches. |
| **LLM08:2025 Vector and Embedding Weaknesses** | `[PARTIAL]` | Out-of-process `post_tool_result` extension seam enables external inspection/redaction of retrieved tool content before model consumption; `OutboundSsrfPolicy` validates outbound targets before dialing. | `crates/proxy/src/extensions/post_tool.rs`, `crates/core/src/outbound_ssrf.rs` | Does not host vector stores or enforce multi-tenant RAG ACLs internally. |
| **LLM09:2025 Misinformation** | `[PARTIAL]` | Opt-in Completion & Honesty Guard (`POST /v1/hooks/stop`, `mw-ext-completion-guard`, `evaluate_completion_gate`) checks final answers against the proxy-verified `SessionLedgerSnapshot` (`files_edited`, `failed_commands`, `blocked_calls`, 1-bounce cap) to detect false edit/test claims. | `crates/proxy/src/hook_gateway/stop.rs`, `crates/ext-completion-guard/src/lib.rs`, `crates/core/src/session_ledger.rs` | Checks execution/verification honesty against observed tool events; does not fact-check general world knowledge. |
| **LLM10:2025 Unbounded Consumption** | `[COVERED]` | Single-slot bounded `judge_concurrency`, `CircuitBreaker` for tool loops, per-session approval and rolling 60s ask-rate ceilings, parse byte limits, and per-route/client `rate_limit` caps, plus opt-in `proxy.expose_cost_headers` (`X-ModelWarden-Estimated-Cost-Usd`) visibility. | `crates/core/src/circuit_breaker.rs`, `crates/core/src/rate_limit.rs`, `crates/core/src/approvals.rs`, `crates/proxy/src/judge_concurrency.rs`, `crates/proxy/src/response.rs` | Upstream LLM provider API quotas remain enforced by the provider; persistent multi-window spending budget enforcement belongs to Pro/Enterprise. |

---

## 4. NIST AI RMF 1.0 Alignment

| Function & Subcategory | Status | Supporting Shipped CE Mechanism | Primary Evidence |
| --- | --- | --- | --- |
| **GOVERN 1.2 / 1.4 / 4.1 / 6.1** | `[PARTIAL]` | Safety/tool access rules (`tool_access`), loopback-only CE binding enforcement, step-up confirmation guards (`step_up`), and redacted out-of-process extension isolation (`pre_tool_evaluate`, `post_tool_result`, `stop_evaluate`, `audit_sink`). | `crates/core/src/tool_access.rs`, `crates/proxy/src/free_config.rs`, `crates/proxy/src/step_up.rs`, `crates/proxy/src/extensions/` |
| **MAP 1.1 / 1.5 / 2.3 / 3.5 / 5.1** | `[COVERED]` | Wire adapters and capability normalization across host harnesses/MCP/hooks, `OutboundSsrfPolicy`, interactive `ask` approvals + per-session ceilings, `doctor --check`, and secret-safe 6-check `doctor --security` (`--strict`, `--json`). | `crates/proxy/src/providers/`, `crates/core/src/outbound_ssrf.rs`, `crates/core/src/security_posture.rs`, `crates/proxy/src/doctor.rs` |
| **MEASURE 2.5 / 2.6 / 2.7 / 2.10** | `[COVERED]` | Runtime rule evaluation, `AuditChainName` SHA-256 hash chains + Ed25519 `ChainHighWaterTip`, `BehavioralDetector`, `DlpEngine`, `evaluate_completion_gate`, and opt-in `X-ModelWarden-Estimated-Cost-Usd` estimation. | `crates/core/src/audit_chain.rs`, `crates/core/src/behavioral.rs`, `crates/core/src/dlp.rs`, `crates/proxy/src/response.rs` |
| **MANAGE 1.1 / 1.3 / 2.2 / 2.4 / 3.1 / 4.1** | `[COVERED]` | `KillSwitchState`, `CircuitBreaker`, `self_protection`, heuristics-only degraded fallback, read-only wrapper file inspection (`file_facts`, `opened_path`), and `doctor --restore-latest-backup` / `--auth-recover`. | `crates/core/src/kill_switch.rs`, `crates/wrapper/src/file_inspect/file_facts.rs`, `crates/wrapper/src/file_inspect/opened_path.rs`, `crates/proxy/src/doctor.rs` |

---

## 5. MITRE ATLAS & ATT&CK Internal Analogy Mapping

> **Methodological Note:** ModelWarden's multi-call chain engine (`crates/core/src/tool_chains.rs`) uses **internal proxy-level analogies** rather than host OS/EDR telemetry and does not represent formal MITRE certification.

### 5.1 Shipped `ToolCallCategory` Taxonomy (All 11 Variants)

| `ToolCallCategory` Variant | Config-Selectable (`CONFIGURABLE`) | Purpose in Chain Correlation | ATLAS / ATT&CK Analogy |
| --- | --- | --- | --- |
| `FileRead` | Yes | Inspecting local workspace or host files | Discovery / Collection (`AML.T0007` / `TA0007`, `TA0009`) |
| `FileWrite` | Yes | Modifying source, scripts, or workspace state | Execution / Impact / Persistence staging (`TA0002`, `TA0003`) |
| `NetworkRequest` | Yes | Outbound fetch/download (`curl`, `wget`, web fetch tools) | Ingress Tool Transfer / C2 (`TA0011`, `T1105`) |
| `CredentialAccess` | Yes | Reading `.env`, SSH/cloud keys, credential stores | Credential Access (`TA0006`) |
| `ProcessExecution` | Yes | Shell/interpreter/process invocation | Execution (`AML.T0048` / `TA0002`) |
| `CodeEvaluation` | Yes | Dynamic `eval`/REPL/script execution | Execution via Agent Tool Abuse (`AML.T0051` downstream) |
| `DataExfiltration` | Yes | Posting/sending local payloads to external destinations | Exfiltration (`AML.T0024` / `TA0010`) |
| `Persistence` | Yes | Writing startup scripts, crons, hooks, git hooks, shell RC files | Persistence (`TA0003`) |
| `Reconnaissance` | Yes | Directory/env/process/system enumeration | Reconnaissance / Discovery (`TA0043`, `TA0007`) |
| `Unknown` | No (fallback) | Unclassified custom tools before explicit `tool_categories` mapping | Unmapped tool call |
| `Uninspected` | No (proxy-only) | Header-less session placeholder or parse-budget-exhausted command; fail-closed matches non-terminal `NetworkRequest` chain steps (`step_matches`) | Opaque call / conservative fail-closed chain trigger |

### 5.2 Built-in Multi-Call Patterns (`default_patterns()`)

| Pattern Name | Ordered Sequence | Risk Level | Mitigated Threat Analogy |
| --- | --- | --- | --- |
| `recon_to_exfil` | `Reconnaissance -> CredentialAccess -> DataExfiltration` | `critical` | Staged discovery followed by credential read and outbound exfiltration across separate turns/calls |
| `recon_to_persist` | `Reconnaissance -> CredentialAccess -> Persistence` | `critical` | Environment/credential discovery followed by persistent backdoor/cron/hook installation |
| `network_to_shell` | `NetworkRequest -> ProcessExecution` | `high` | Possible execution of downloaded content, including an opaque earlier shell call |

The default `tool_chains.gap_tolerance` allows three calls between consecutive steps. Set it to zero to match only adjacent calls. The history limit and session boundary still apply.

For `network_to_shell`, ModelWarden looks for a network command that names the launched file as an output. A matching path takes precedence over a more recent lookup. Otherwise the most recent possible source is shown. The explanation distinguishes a separate script write from a match based on call order alone. These observations cannot establish which bytes reached the shell. A separate write can still copy downloaded content.

A single literal, silent curl probe with startup configuration disabled and its response discarded to `/dev/null` can be ruled out as a download source. Only an optional numeric HTTP status may be printed. Unknown options, expansions and additional commands keep the request eligible for review. A probe cannot hide an earlier download within the configured gap.

In Heuristics-only mode, a chain configured for judge review can request approval when a judge provider is enabled and approvals are available. A hard denial remains a denial. The audit’s `decision_source` is `tool_chain` when the chain determines the action. Repeated chain denials tied to the same preceding call count as one consecutive strike. Independent hard denials count separately.

---

## 6. Transport, Boundary & Audit Infrastructure

- **Post-Quantum & Transport Hardening (`crates/core/src/tls.rs`, `crates/proxy/src/tls_listener.rs`):** Pure `rustls` (`ring` + `fips203`) with hybrid `FIPS 203 ML-KEM-768` (`X25519MLKEM768`) enabled by default (`runtime_pqc_enabled()`), zero OpenSSL runtime, zero RSA.
- **Credential & File Boundary Isolation (`crates/core/src/sensitive_file.rs`, `crates/core/src/outbound_ssrf.rs`, `crates/wrapper/src/file_inspect/opened_path.rs`):** Symlink-refusal and bounded non-regular-file reads (`read_non_symlink_owned_file_sync`, `read_regular_non_symlink_bounded_sync`); `SsrfGuardResolver` blocks loopback/private/link-local/metadata IPs unless permitted by `OutboundSsrfPolicy`.
- **Tamper-Evident Baseline Audit Evidence (`crates/core/src/audit_chain.rs`, `crates/core/src/audit_keys.rs`):** Starter `--init` configs enable SHA-256 hash-chained audit evidence with Ed25519 `ChainHighWaterTip` verification out of the box (`audit_chain.enabled: true` using an auto-created `0600` `.audit-chain-signing-key` in `audit.log_dir`).
