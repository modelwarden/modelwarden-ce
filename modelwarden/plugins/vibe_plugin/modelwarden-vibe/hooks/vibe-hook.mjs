#!/usr/bin/env node
// ModelWarden plugin for Mistral Vibe 3.0.4: native pre_tool / post_tool hook.
//
//   node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" pre_tool    (strict, timeout 3600 s)
//   node "$PLUGIN_ROOT/hooks/vibe-hook.mjs" post_tool   (not strict, timeout 15 s; redacts/blocks secret leaks)
//
// pre_tool sends the call Vibe is about to run to the local ModelWarden proxy
// (POST /v1/hooks/tool-call) and maps the verdict onto Vibe's hook protocol
// (vibe/plugins/builtins/vibe/skills/vibe/SKILL.md, "Wire protocol";
// mistralai_vibe_local_harness/vibe/_foreign_hooks.py:_interpret_stdout):
//   exit 0 + empty stdout             no opinion: Vibe's own approval applies
//   exit 0 + {"decision":"deny",...}  the call is refused; `reason` reaches the model
//   non-zero exit / timeout           Vibe's failure path (strict: denied)
//
// Invariants:
// 1. pre_tool always exits 0. stdout is empty (ModelWarden "none") or exactly
//    one {"decision":"deny","reason":...} object. It never prints an allow
//    decision, so ModelWarden can never skip Vibe's own approval prompt.
// 2. Fail-closed: an unreachable proxy, a timeout, a non-200 answer, a verdict
//    that is not JSON or names no known decision, a missing key, or hook input
//    that is not a usable pre_tool event all deny. MODELWARDEN_FAIL_OPEN=1
//    (or true/yes/on) lets exactly those failures through and writes one
//    warning line to stderr. A ModelWarden "deny" or "ask" verdict always
//    denies, whatever the fail policy.
// 3. "ask" denies: Vibe has no dialog this hook can open. The proxy holds an
//    ask for clients it knows cannot ask (codex/opencode/pi/vibe) and answers
//    once it is decided, so an "ask" here comes only from an older proxy or
//    without an approval flow; see README.
// 4. The pre_tool wait, counted from the start of the hook, is 560 s (the
//    proxy's 240 s evaluation budget plus its 300 s approval hold and grace)
//    moved by however much the proxy's time for a call (T, `hook_budget_ms`,
//    kept per session in $PLUGIN_DATA) exceeds 240 s. It stays 10 s inside the
//    3600 s timeout in ai.mistral.vibe/hooks.toml, so this hook answers before
//    Vibe gives up, and each request declares what is left of it
//    (`client_deadline_ms`) so the proxy answers first. After the answer the
//    hook touches no file: a detached writer keeps a changed T.
// 5. The client key goes only into the Authorization: Bearer header. It is
//    never printed, logged or put into a reason.
// 6. post_tool reports tool outcomes to /v1/hooks/tool-outcome and, when
//    configured by the proxy, inspects tool output for secret redaction or
//    blocking (failing closed on proxy errors under strict redaction policy);
//    it exits 0 without exposing the client key.
// 7. Tool names and arguments are mapped to the shape the MODEL used before
//    they are sent (TOOL_MAP / modelFacingCall below).
//
// Zero dependencies: Node built-ins only.

import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  lstatSync,
  mkdirSync,
  opendirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
  renameSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const PLUGIN_VERSION = "0.1.3";
/** The proxy's client label for this plugin (`client` in every request). */
export const HOOK_CLIENT = "vibe";
export const DEFAULT_BASE_URL = "http://127.0.0.1:3758";
/**
 * Vibe's pre_tool `timeout` in ai.mistral.vibe/hooks.toml. Vibe 3.0.4 honours
 * 3600 s (a hook answering at 3,500 s was neither killed nor ignored; plan
 * hook-deadline-follows-timeout-020, step 0). The hook's wait stays
 * AGENT_HOOK_MARGIN_MS inside it.
 */
export const AGENT_HOOK_TIMEOUT_MS = 3_600_000;
export const AGENT_HOOK_MARGIN_MS = 10_000;
/** The proxy's time for one call (T) before it has said one: 240 s (contract v1.1). */
export const DEFAULT_HOOK_BUDGET_MS = 240_000;
/**
 * The built-in wait for one pre_tool verdict at T = 240 s, counted from the
 * start of the hook: the proxy's evaluation budget (240 s) plus its approval
 * hold (300 s) plus grace (contract v1.1 needs at least 550 s).
 */
export const PRE_TOOL_HTTP_TIMEOUT_MS = 560_000;
/** The extra time the last-resort timer gives the request's own deadline. */
const BELT_GRACE_MS = 5_000;
const HOOK_BUDGET_DIR = "hook-budget";
const HOOK_BUDGET_MAX_BYTES = 256;
const HOOK_BUDGET_MAX_AGE_MS = 7 * 24 * 3600 * 1000;

/** A `hook_budget_ms` worth keeping: a positive integer, else undefined. */
export function validHookBudget(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

/**
 * The pre_tool wait for the proxy's T: the built-in wait moved by however much
 * T exceeds 240 s, never below it and never past Vibe's timeout less the margin.
 */
export function preToolWaitMs(budgetMs) {
  const budget = validHookBudget(budgetMs) ?? DEFAULT_HOOK_BUDGET_MS;
  return Math.min(AGENT_HOOK_TIMEOUT_MS - AGENT_HOOK_MARGIN_MS,
    Math.max(PRE_TOOL_HTTP_TIMEOUT_MS, PRE_TOOL_HTTP_TIMEOUT_MS + budget - DEFAULT_HOOK_BUDGET_MS));
}
/** Deadline for one post_tool outcome report; well below its 15 s timeout. */
export const OUTCOME_HTTP_TIMEOUT_MS = 2_000;
/** Default connect timeout & cooldown for multi-endpoint failover. */
export const DEFAULT_CONNECT_TIMEOUT_MS = 1_500;
export const DEFAULT_FAILOVER_COOLDOWN_MS = 15_000;
const CA_CERT_MAX_BYTES = 128 * 1024;
const ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024;
/** Host `post_agent` timeout in ai.mistral.vibe/hooks.toml (15 s) and flush margin. */
export const POST_AGENT_HOOK_TIMEOUT_MS = 15_000;
export const POST_AGENT_FLUSH_MARGIN_MS = 500;
/** Default fail-open deadline for one post_agent / stop check (clamped 1..=14.5 s). */
export const STOP_HTTP_TIMEOUT_MS = 10_000;
export const STOP_MAX_TIMEOUT_MS = POST_AGENT_HOOK_TIMEOUT_MS - POST_AGENT_FLUSH_MARGIN_MS;
export const STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024;

export function resolveStopTimeoutMs(env = process.env) {
  const raw = firstNonEmpty(env?.MODELWARDEN_STOP_TIMEOUT_MS);
  if (raw === "") return STOP_HTTP_TIMEOUT_MS;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return STOP_HTTP_TIMEOUT_MS;
  return Math.min(Math.max(1_000, Math.floor(num)), STOP_MAX_TIMEOUT_MS);
}

/**
 * Truncate text to at most `maxBytes` UTF-8 bytes on a Unicode codepoint
 * boundary (never splitting multi-byte UTF-8 sequences or surrogate pairs).
 */
export function truncateUtf8Bytes(text, maxBytes = STOP_FINAL_RESPONSE_MAX_BYTES) {
  if (typeof text !== "string" || text === "" || maxBytes <= 0) return "";
  const safe = wellFormed(text);
  if (Buffer.byteLength(safe, "utf8") <= maxBytes) return safe;
  let bytes = 0;
  let out = "";
  for (const ch of safe) {
    const chBytes = Buffer.byteLength(ch, "utf8");
    if (bytes + chBytes > maxBytes) break;
    out += ch;
    bytes += chBytes;
  }
  return out;
}
const MAX_SMALL_FILE_BYTES = 64 * 1024;
const MAX_RESPONSE_BYTES = 64 * 1024;
/** Larger response ceiling solely for `/v1/hooks/tool-outcome` redaction responses (JSON-escaped 512 KiB + envelope). */
export const MAX_OUTCOME_RESPONSE_BYTES = 4 * 1024 * 1024;
const REASON_MAX = 600;
const TRUE_VALUES = new Set(["1", "true", "yes", "on"]);
const FALSE_VALUES = new Set(["0", "false", "no", "off"]);
export const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
export const CONTEXT_LATEST_REQUESTS_MARK = "1";
export const CONTEXT_RECORDS_MARK = "escaped-v2";
const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
const SUBAGENT_TASK_LABEL = "[subagent task] ";
const SUBAGENT_PARENT_MESSAGES = 3;
const VIBE_CONTEXT_MAX_TOTAL_BYTES = 4 * 1024 * 1024;
const VIBE_JOURNAL_TAIL_BYTES = 2 * 1024 * 1024;
const VIBE_CHUNK_MAX_BYTES = 2 * 1024 * 1024;
const VIBE_GENERATION = /^[0-9]{1,32}$/;
const VIBE_CHUNK_DIGEST = /^[0-9a-f]{64}$/;
const VIBE_JOURNAL_REL_PATH = /^journal\/([0-9]{1,32}\.jsonl)$/;
const VIBE_DIR_ENTRY_LIMIT = 1_000;
const VIBE_PARENT_SEGMENT = /^[A-Za-z0-9._-]{1,128}$/;
// The proxy's rules for these fields: response.rs valid_native_session_id
// (ASCII, no whitespace or control characters) and hook_gateway/mod.rs
// is_label (MAX_TOOL_USE_ID_BYTES). A call id outside the rule is left out
// (the proxy derives one), as the pi plugin does, instead of a 400 that would
// deny every call.
const SESSION_ID = /^[\x21-\x7e]{1,256}$/;
const CALL_ID = /^[A-Za-z0-9._-]{1,256}$/;
const GATEWAY_LABEL = /^[A-Za-z0-9._-]+$/;
// The proxy's label rule for agent_id (hook_gateway/mod.rs is_label,
// MAX_AGENT_ID_BYTES = 128). Any other value fails the whole call, so a child id
// outside it is left out instead.
const AGENT_ID = /^[A-Za-z0-9._-]{1,128}$/;
const AUDIT_URL_PATTERN = /^\/admin\/audit\?event_id=[0-9a-fA-F-]{36}$/;

/**
 * Deterministically normalize a `tool_use_id` (max 256) or `agent_id` (max 128)
 * to satisfy `hook_gateway::is_label` (`[A-Za-z0-9._-]`). Valid labels pass
 * through unchanged; any other non-empty string hashes to `mw_<sha256_hex>`,
 * matching `dedupe::normalize_call_id` on the proxy.
 */
export function sanitizeLabel(value, maxBytes = 256) {
  if (typeof value !== "string" || value === "") return undefined;
  if (Buffer.byteLength(value, "utf8") <= maxBytes && GATEWAY_LABEL.test(value)) {
    return value;
  }
  return `mw_${createHash("sha256").update(value, "utf8").digest("hex")}`;
}

/**
 * Resolve the session id trusted for local Offline bypass. Only Vibe's native
 * payload `parent_session_id` (or the session's own id) may unlock an Offline
 * grant — never the ambient `MODELWARDEN_PARENT_SESSION` env var.
 */
export function resolveOfflineSessionId(input) {
  const native = input?.parent_session_id;
  if (typeof native === "string" && SESSION_ID.test(native)) return native;
  return input?.session_id;
}

// ---------------------------------------------------------------------------
// Session mapping: a subagent's calls run under its direct parent's session
// ---------------------------------------------------------------------------
//
// Vibe gives a subagent its own session id (`child-…`) and names its direct
// parent in the hook payload's top-level `parent_session_id`. Reporting the
// subagent's calls under the parent's id groups them with the parent in the audit
// and dashboard, and is what lets a session-level setting cover subagents once
// Vibe has session modes (it is not a session-mode harness yet). A grandchild maps
// to its direct parent, not the root: the payload carries no root id.
//
// When the payload carries no parent (top-level `parent_session_id` absent or
// null — e.g. a host harness whose native metadata parent is null), the
// launcher's `MODELWARDEN_PARENT_SESSION` is an OPTIONAL host-driven fallback.
// It is used only when it is a valid SESSION_ID, the child id is a valid
// AGENT_ID, and it is not the child itself; anything else is ignored (never
// trimmed) and the child's own session is kept. An explicit but malformed
// native parent never falls back to the env. This only groups audit/session
// identity — it is not an authorization, permission or policy inheritance
// grant — and only the top-level payload field is read, never tool_input.
//
// One shared helper resolves the attribution so pre_tool and post_tool cannot
// drift: {sessionId} goes on the wire as `session_id`, {agentId} (undefined
// unless a parent was used and the child id is a valid label) as `agent_id`.
export function resolveAttribution(input, env) {
  const child = input.session_id;
  const childLabel = typeof child === "string" && AGENT_ID.test(child) ? child : undefined;
  const native = input.parent_session_id;
  if (native !== undefined && native !== null) {
    // A valid native parent always wins, even over a conflicting/invalid env;
    // a malformed native parent means no env fallback at all.
    if (typeof native === "string" && SESSION_ID.test(native)) {
      return { sessionId: native, agentId: childLabel };
    }
    return { sessionId: child, agentId: undefined };
  }
  const host = env?.MODELWARDEN_PARENT_SESSION;
  if (typeof host === "string" && SESSION_ID.test(host) && childLabel !== undefined && host !== child) {
    return { sessionId: host, agentId: childLabel };
  }
  return { sessionId: child, agentId: undefined };
}

// ---------------------------------------------------------------------------
// Tool name / argument mapping (Vibe 3.0.4 hook payload -> what the model used)
// ---------------------------------------------------------------------------
//
// Vibe's hook payload names a tool by its QUALIFIED name (`file_system.bash`,
// `mcp_<server>.<tool>`): _foreign_hooks.py:157-167 (_stdin_payload) ->
// _hook_matcher.py:104-107 (qualified_tool_name, `f"{group_name}.{tool_name}"`
// for provided tools). The model calls builtins by the names in
// _hook_matcher.py:61-87 (_BUILTIN_MODEL_NAMES, "What the model calls each
// builtin"), and a direct provided tool by its own name, the part after the
// group (protocol.py:588-594 rejects duplicate direct names across groups).
// (Paths: mistralai_vibe_local_harness/ in Vibe's uv tool site-packages.)
//
// Arguments: the hook payload's tool_input is author-facing, renamed from the
// runtime (model) arguments by _foreign_hooks.py:197-205 (_AUTHOR_ARGUMENTS:
// read_file/write_file `path` -> `file_path`, bash `timeout_seconds` ->
// `timeout`). `rename` undoes exactly that, under the same guard as
// _foreign_hooks.py:208-233 (_RUNTIME_ARGUMENTS): only when the author key is
// present and the runtime key is not. Every other field is kept unchanged
// (edit and process.start have no translation there).
export const TOOL_MAP = Object.freeze({
  "file_system.bash": { name: "bash", rename: ["timeout", "timeout_seconds"] },
  "file_system.read_file": { name: "read_file", rename: ["file_path", "path"] },
  "file_system.write_file": { name: "write_file", rename: ["file_path", "path"] },
  "file_system.edit": { name: "edit" },
  "process.start": { name: "process_start" },
  "process.output": { name: "process_output" },
  "process.write": { name: "process_write" },
  "process.list": { name: "process_list" },
  "process.stop": { name: "process_stop" },
  "vibe.todo": { name: "todo" },
  "vibe.unified_harness_scratchpad": { name: "unified_harness_scratchpad" },
  "vibe.search_tool_functions": { name: "search_tool_functions" },
  "self.wait": { name: "wait" },
  "self.sleep": { name: "sleep" },
  "skill.read": { name: "skill" },
  "agents.list_configs": { name: "agents_list_configs" },
  "agents.list": { name: "agents_list" },
  "agents.spawn": { name: "agents_spawn" },
  "agents.send_message": { name: "agents_send_message" },
  "agents.interrupt": { name: "agents_interrupt" },
  // Retired spellings Vibe still matches for replayed calls (_hook_matcher.py:80-87).
  "subagent.list": { name: "agent_list" },
  "subagent.spawn": { name: "agent_spawn" },
  "subagent.wait": { name: "agent_wait" },
  "subagent.send_message": { name: "agent_message" },
  "subagent.interrupt": { name: "agent_interrupt" },
  "subagent.stop": { name: "agent_stop" },
});

// MCP groups are `mcp_<server>` (_mcp_naming.py:98-125, _group_names; server
// characters outside [A-Za-z0-9_$] become `_`, a collision adds a digest).
// Vibe 3.0.4 gives MCP tools no direct name at all: they are exposed
// "programmatic" only (mistralai_vibe_local_harness/vibe/_host.py:5091-5116),
// so the model reaches them as `tools.mcp_<server>.<tool>(...)` inside
// run_typescript. They are sent in ModelWarden's MCP form
// `mcp__<server>__<tool>` (hook_gateway/mod.rs:432-436, mcp_parts), so the
// proxy keeps the server and an MCP tool named `bash` is never judged as
// Vibe's builtin bash.
const MCP_QUALIFIED = /^mcp_([^.]+)\.(.+)$/;

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function renamed(input, from, to) {
  if (!isPlainObject(input) || !(from in input) || to in input) return input;
  const out = { [to]: input[from] };
  for (const [key, value] of Object.entries(input)) if (key !== from) out[key] = value;
  return out;
}

/**
 * The tool name and arguments in the shape the model used, from a Vibe hook
 * payload's qualified `tool_name` and author-facing `tool_input`.
 */
export function modelFacingCall(qualifiedName, toolInput) {
  const row = Object.hasOwn(TOOL_MAP, qualifiedName) ? TOOL_MAP[qualifiedName] : undefined;
  if (row) {
    return { name: row.name, input: row.rename ? renamed(toolInput, ...row.rename) : toolInput, unmapped: false };
  }
  const mcp = MCP_QUALIFIED.exec(qualifiedName);
  if (mcp) {
    const [, server, tool] = mcp;
    const mapped = `mcp__${server}__${tool}`;
    // The proxy splits `mcp__<server>__<tool>` at the first `__` (mcp_parts).
    // Map only when that split gives back exactly this server and tool, and
    // neither part holds a `__`: otherwise `mcp_a__b.c` and
    // `mcp_a.b__c` would both become `mcp__a__b__c` and one server's policy
    // would apply to another's tool. Such a name goes verbatim, qualified.
    const rest = mapped.slice("mcp__".length);
    const split = rest.indexOf("__");
    const roundTrips = rest.slice(0, split) === server && rest.slice(split + 2) === tool;
    if (!server.includes("__") && !tool.includes("__") && roundTrips) {
      return { name: mapped, input: toolInput, unmapped: false };
    }
    return { name: qualifiedName, input: toolInput, unmapped: true };
  }
  // Any other name goes to ModelWarden UNCHANGED, still qualified:
  // stripping an unknown `file_system.x` or `process.x` to a bare
  // leaf could make it look like a harmless known tool. Mark unmapped so the
  // proxy strengthens the heuristic tier to Flag for Judge review.
  return { name: qualifiedName, input: toolInput, unmapped: true };
}

// ---------------------------------------------------------------------------
// Proxy address and client key (subset of the Claude Code plugin's common.mjs)
// ---------------------------------------------------------------------------

function firstNonEmpty(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return "";
}

/** A proxy address without a trailing slash or `/v1`. */
export function normalizeBaseUrl(raw) {
  let base = firstNonEmpty(raw) || DEFAULT_BASE_URL;
  base = base.replace(/\/+$/, "");
  if (base.endsWith("/v1")) base = base.slice(0, -3);
  return base;
}

function isHttpUrl(value) {
  try {
    const url = new URL(value);
    return url.protocol === "http:" || url.protocol === "https:";
  } catch {
    return false;
  }
}

function authorityParts(value) {
  const match = /^(https?):\/\/([^/?#\\]*)/i.exec(value);
  if (!match) return null;
  const authority = match[2];
  const hostPortPart = authority.slice(authority.lastIndexOf("@") + 1);
  let host = hostPortPart;
  let port = null;
  if (hostPortPart.startsWith("[")) {
    const end = hostPortPart.indexOf("]");
    if (end < 0) return null;
    host = hostPortPart.slice(0, end + 1);
    const tail = hostPortPart.slice(end + 1);
    if (tail !== "") {
      if (!tail.startsWith(":")) return null;
      port = tail.slice(1);
    }
  } else {
    const colon = hostPortPart.lastIndexOf(":");
    if (colon >= 0) {
      host = hostPortPart.slice(0, colon);
      port = hostPortPart.slice(colon + 1);
    }
  }
  const urlPath = value.slice(match[0].length).split(/[?#]/, 1)[0];
  return { scheme: match[1].toLowerCase(), authority, host, port, path: urlPath };
}

function isCanonicalIpv4(host) {
  const parts = host.split(".");
  if (parts.length !== 4) return false;
  for (const part of parts) {
    if (!/^(?:0|[1-9][0-9]{0,2})$/.test(part)) return false;
    const n = Number(part);
    if (n < 0 || n > 255) return false;
  }
  return true;
}

function isNonPublicIpv4(host) {
  if (!isCanonicalIpv4(host)) return false;
  const [a, b] = host.split(".").map(Number);
  return a === 0 || a === 10 || a === 127
    || (a === 100 && b >= 64 && b <= 127)
    || (a === 169 && b === 254)
    || (a === 172 && b >= 16 && b <= 31)
    || (a === 192 && b === 168);
}

export function isLoopbackHost(hostname) {
  const host = String(hostname ?? "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (host === "localhost" || host === "::1") return true;
  if (isCanonicalIpv4(host) && host.startsWith("127.")) return true;
  return /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host);
}

export function trustedForAllow(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && isLoopbackHost(url.hostname);
  } catch {
    return false;
  }
}

function localHostname(hostname) {
  const host = hostname.toLowerCase().replace(/^\[(.*)\]$/, "$1");
  const dnsHost = host.replace(/\.+$/, "");
  if (
    dnsHost === "localhost" || dnsHost.endsWith(".localhost")
    || ["localhost.localdomain", "localhost6", "localhost6.localdomain6",
      "ip6-localhost", "ip6-loopback"].includes(dnsHost)
    || isNonPublicIpv4(host)
    || host === "::1" || host === "::" || host === "::ffff:0:0"
    || /^::(?:ffff:)?7f[0-9a-f]{2}:[0-9a-f]{1,4}$/.test(host)
  ) return true;
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(host);
  if (mappedHex) {
    const hi = parseInt(mappedHex[1], 16);
    const lo = parseInt(mappedHex[2], 16);
    const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    return isNonPublicIpv4(v4);
  }
  const mappedDot = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(host);
  if (mappedDot && isNonPublicIpv4(mappedDot[1])) return true;
  return false;
}

/** K-72 destination inspection: rejects malformed URLs, numeric IPv4 aliases,
 *  dot/encoded path traversals, control characters, and userinfo on inferred URLs. */
export function inspectDestination(raw) {
  const invalid = Object.freeze({
    url: null, parsed: false, local: true, comparable: false, origin: null, remoteExempt: false,
  });
  if (typeof raw !== "string" || raw.length > 8192 || raw.trim() === "") return invalid;
  const value = raw.trim();
  let url;
  try { url = new URL(value); } catch { return invalid; }
  if (!["http:", "https:"].includes(url.protocol) || url.hostname === "") return invalid;
  const parts = authorityParts(value);
  const host = url.hostname.toLowerCase();
  const local = localHostname(host);
  const port = url.port === "" ? (url.protocol === "https:" ? 443 : 80) : Number(url.port);
  const origin = `${url.protocol}//${host}:${port}`;
  const rawHost = parts?.host.toLowerCase() ?? "";
  const asciiHost = rawHost.startsWith("[")
    ? /^\[[0-9a-f:.]+\]$/.test(rawHost)
    : /^[a-z0-9.-]+$/.test(rawHost);
  const numericAlias = /^\d+\.\d+\.\d+\.\d+$/.test(host) && rawHost !== host;
  const validPort = parts?.port === null
    || (typeof parts?.port === "string" && /^[0-9]+$/.test(parts.port)
      && Number(parts.port) >= 1 && Number(parts.port) <= 65535);
  const rawPath = parts?.path ?? "";
  const safePath = !rawPath.split("/").some((part) => part === "." || part === "..")
    && !/%(?:2e|2f|5c)/i.test(rawPath) && !/%(?![0-9a-f]{2})/i.test(rawPath);
  const comparable = parts !== null && `${parts.scheme}:` === url.protocol
    && asciiHost && !numericAlias && validPort && safePath
    && !/[\u0000-\u001f\u007f]/.test(raw) && !/\s|\\/.test(value)
    && !parts.authority.includes("@") && !value.includes("?") && !value.includes("#");
  const remoteExempt = !local && parts !== null && asciiHost && !numericAlias
    && `${parts.scheme}:` === url.protocol;
  return Object.freeze({ url, parsed: true, local, comparable, origin, remoteExempt });
}

/** Sanitized base URL for user-facing audit links and diagnostics: strips userinfo, query, fragment. */
export function displayBaseUrl(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol !== "http:" && url.protocol !== "https:") return "the configured proxy";
    const pathname = url.pathname.replace(/\/+$/, "");
    return `${url.origin}${pathname === "/" ? "" : pathname}`;
  } catch {
    return "the configured proxy";
  }
}

/** Validate a resolved destination before sending any request or credential (K-72). */
export function validateDestination(settings, { credential = false } = {}) {
  const raw = settings?.rawBaseUrl ?? settings?.baseUrl ?? "";
  const dest = inspectDestination(raw);
  if (!dest.parsed) throw new Error("invalid proxy destination");
  const urlCredential = dest.url.username !== "" || dest.url.password !== "";
  const hasCred = Boolean(credential || settings?.keySource?.kind === "static" || urlCredential);
  const source = settings?.addressSource ?? "default";
  if (source === "explicit") {
    // R8-34: enforce comparable checks (no userinfo, query, fragment, unsafe path) even on explicit sources.
    if (!dest.comparable) throw new Error("proxy destination refused");
    return dest;
  }
  if (source === "discovery") {
    if (!dest.comparable) throw new Error("proxy discovery destination is not comparable");
    return dest;
  }
  if (!dest.comparable) throw new Error("proxy destination refused");
  if (!hasCred) return dest;
  throw new Error("ModelWarden destination refused: choose an explicit proxy address or current discovery.");
}

/**
 * Read a small file that must belong to the current user. On POSIX a file
 * another user owns or can write is refused (it could send this hook, and its
 * key, to another server); `privateOnly` also refuses group/world-readable.
 */
export function readOwnedFile(file, { privateOnly = false, platform = process.platform } = {}) {
  // O_NOFOLLOW | O_NONBLOCK on POSIX: symlinks fail immediately and a FIFO
  // opens at once and fails the regular-file check below instead of blocking.
  const openFlags = fsConstants.O_RDONLY
    | (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
  const fd = openSync(file, openFlags);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error("not a regular file");
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) throw new Error("owned by another user");
      const forbidden = privateOnly ? 0o077 : 0o022;
      if ((stat.mode & forbidden) !== 0) {
        throw new Error(privateOnly ? "readable by other users" : "writable by other users");
      }
    }
    if (stat.size > MAX_SMALL_FILE_BYTES) throw new Error("too large");
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, length).toString("utf8");
  } finally {
    closeSync(fd);
  }
}

// ---------------------------------------------------------------------------
// The proxy's time for one call (T), kept per session
// ---------------------------------------------------------------------------
//
// The proxy sends T (`hook_budget_ms`) with every verdict (plan
// hook-deadline-follows-timeout-020). Each pre_tool is a new process, so the
// session's latest T is kept in $PLUGIN_DATA/hook-budget/<sha256(session)[:32]>.json,
// 0600 in a 0700 directory. A kept T can only lengthen the wait
// (preToolWaitMs). Reading or writing it never changes a verdict and writes
// nothing to stdout or stderr; without PLUGIN_DATA nothing is kept.

/** This session's T file, or "" without a data directory or a session. */
export function hookBudgetFile(dataDir, sessionId) {
  if (typeof dataDir !== "string" || dataDir === "" || typeof sessionId !== "string" || sessionId === "") return "";
  const name = createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32);
  return path.join(dataDir, HOOK_BUDGET_DIR, `${name}.json`);
}

/**
 * This session's kept T, or undefined. Read strictly: a regular file opened
 * without following a symlink, owned by this user with mode 0600 (not checked
 * on native Windows), at most 256 bytes.
 */
export function readHookBudget(dataDir, sessionId, { platform = process.platform } = {}) {
  const file = hookBudgetFile(dataDir, sessionId);
  return file ? readHookBudgetAt(file, platform) : undefined;
}

/** The T kept in `file`, read as readHookBudget says, or undefined. */
function readHookBudgetAt(file, platform) {
  let fd;
  try {
    // O_NONBLOCK: a FIFO here opens at once and fails the regular-file check
    // instead of blocking the hook before it can answer.
    fd = openSync(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > HOOK_BUDGET_MAX_BYTES) return undefined;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o600) return undefined;
    }
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    return validHookBudget(JSON.parse(buffer.subarray(0, length).toString("utf8"))?.hook_budget_ms);
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

/**
 * Keep `value` as this session's T when it is a positive integer and differs
 * from the kept one. Best effort and silent: returns whether the file now
 * holds it, and never throws.
 */
export function writeHookBudget(dataDir, sessionId, value, { now = Date.now(), platform = process.platform } = {}) {
  const file = hookBudgetFile(dataDir, sessionId);
  if (!file) return false;
  return writeHookBudgetFile(path.dirname(file), path.basename(file, ".json"), value, { now, platform });
}

/**
 * writeHookBudget by the file's parts: `dir` an absolute hook-budget folder,
 * `name` the 32-hex session digest. The detached writer gets only these and T,
 * never the session id (keepHookBudgetLater).
 */
export function writeHookBudgetFile(dir, name, value, { now = Date.now(), platform = process.platform } = {}) {
  const budget = validHookBudget(value);
  if (budget === undefined || typeof dir !== "string" || !path.isAbsolute(dir) || path.basename(dir) !== HOOK_BUDGET_DIR
    || typeof name !== "string" || !/^[0-9a-f]{32}$/.test(name)) return false;
  const file = path.join(dir, `${name}.json`);
  if (readHookBudgetAt(file, platform) === budget) return true;
  const temp =path.join(dir, `.tmp-${process.pid}-${now}-${Math.random().toString(16).slice(2)}`);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stat = lstatSync(dir);
    if (!stat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) return false;
    }
    writeFileSync(temp, JSON.stringify({ hook_budget_ms: budget }), { mode: 0o600, flag: "wx" });
    renameSync(temp, file);
  } catch {
    try {
      unlinkSync(temp);
    } catch {
      // Never written, or a data path that is not a directory: nothing to remove.
    }
    return false;
  }
  sweepHookBudgets(dir, now);
  return true;
}

/**
 * The detached writer's whole program: one fixed text. Every
 * value it needs comes in its argv, never pasted into the code: the hooks
 * folder (it imports its vibe-hook.mjs from there), the hook-budget folder, the
 * 32-hex name and T. A quote or `${` in a home or plugin path stays data.
 */
export const HOOK_BUDGET_WRITER = 'import { join } from "node:path"; import { pathToFileURL } from "node:url"; '
  + "const [hooks, dir, name, budget] = process.argv.slice(1); "
  + 'const { writeHookBudgetFile } = await import(pathToFileURL(join(hooks, "vibe-hook.mjs")).href); '
  + "writeHookBudgetFile(dir, name, Number(budget));";

/**
 * Keep `budget` in the T file `file` from a detached process, after the answer
 * is written. This hook then never touches the filesystem again, so a stalled
 * write or sweep can't hold it past its answer: Vibe waits for this process to
 * exit. In-process that can't be bounded, because process.exit joins libuv's
 * threadpool and a stalled async write holds the exit too. The
 * writer is this Node (process.execPath, no PATH lookup) running a fixed
 * program (HOOK_BUDGET_WRITER) that imports this file from the folder in its
 * argv; no new file ships. Its argv holds only this folder (never this file,
 * so isEntryModule() is false and the writer runs no hook), the hook-budget
 * folder, the 32-hex name and T: never the session id. Its environment is
 * empty but for what Windows itself needs, and its stdio is ignored. Best
 * effort: returns whether the writer started, never throws.
 */
export function keepHookBudgetLater(file, budget) {
  try {
    const env = process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {};
    const child = spawn(
      process.execPath,
      ["--input-type=module", "-e", HOOK_BUDGET_WRITER, "--", path.dirname(fileURLToPath(import.meta.url)),
        path.dirname(file), path.basename(file, ".json"), String(budget)],
      { detached: true, stdio: "ignore", windowsHide: true, env },
    );
    child.on("error", () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

export const OUTPUT_REDACTION_DIR = "output-redaction";
export const OUTPUT_REDACTION_MAX_BYTES = 512 * 1024;
export const OUTPUT_REDACTION_TIMEOUT_MS = 10_000;
const OUTPUT_REDACTION_FILE_MAX_BYTES = 1024;

function canonicalRedactionOrigin(value) {
  if (typeof value !== "string" || value.trim() === "") return undefined;
  const info = inspectDestination(value);
  return info.parsed && info.origin ? info.origin : undefined;
}

export function normalizeOutputRedaction(value) {
  if (!isPlainObject(value)) return undefined;
  const mode = value.mode === "redact" || value.mode === "block" ? value.mode : undefined;
  if (!mode) return undefined;
  // R5-18: default to fail_closed unless fail_open is explicitly configured.
  const fail_policy = value.fail_policy === "fail_open" ? "fail_open" : "fail_closed";
  const codex_block_on_secret_leak = value.codex_block_on_secret_leak === true;
  const origin = value.origin !== undefined ? canonicalRedactionOrigin(value.origin) : undefined;
  if (value.origin !== undefined && origin === undefined) return undefined;
  return origin !== undefined
    ? { mode, fail_policy, codex_block_on_secret_leak, origin }
    : { mode, fail_policy, codex_block_on_secret_leak };
}

export function sameOutputRedaction(a, b) {
  if (a === undefined && b === undefined) return true;
  if (!a || !b) return false;
  return a.mode === b.mode
    && a.fail_policy === b.fail_policy
    && a.codex_block_on_secret_leak === b.codex_block_on_secret_leak
    && a.origin === b.origin;
}

export function outputRedactionFile(dataDir, sessionId) {
  if (typeof dataDir !== "string" || dataDir === "" || typeof sessionId !== "string" || sessionId === "") return "";
  const name = createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32);
  return path.join(dataDir, OUTPUT_REDACTION_DIR, `${name}.json`);
}

export function readOutputRedactionState(dataDir, sessionId, { platform = process.platform } = {}) {
  const file = outputRedactionFile(dataDir, sessionId);
  if (!file) return { state: "absent", policy: undefined };
  let fd;
  try {
    fd = openSync(file, fsConstants.O_RDONLY | (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0));
  } catch (error) {
    if (error?.code === "ENOENT") return { state: "absent", policy: undefined };
    return { state: "error", policy: undefined };
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > OUTPUT_REDACTION_FILE_MAX_BYTES) return { state: "error", policy: undefined };
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o600) return { state: "error", policy: undefined };
    }
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    const parsed = normalizeOutputRedaction(JSON.parse(buffer.subarray(0, length).toString("utf8")));
    if (!parsed) return { state: "error", policy: undefined };
    return { state: "present", policy: parsed };
  } catch {
    return { state: "error", policy: undefined };
  } finally {
    closeSync(fd);
  }
}

export function readOutputRedaction(dataDir, sessionId, { platform = process.platform } = {}) {
  return readOutputRedactionState(dataDir, sessionId, { platform }).policy;
}

function readOutputRedactionAt(file, platform) {
  let fd;
  try {
    fd = openSync(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > OUTPUT_REDACTION_FILE_MAX_BYTES) return undefined;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o600) return undefined;
    }
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    return normalizeOutputRedaction(JSON.parse(buffer.subarray(0, length).toString("utf8")));
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

export function writeOutputRedactionFile(dir, name, rawValue, { now = Date.now(), platform = process.platform, sweep = true } = {}) {
  if (typeof dir !== "string" || !path.isAbsolute(dir) || path.basename(dir) !== OUTPUT_REDACTION_DIR
    || typeof name !== "string" || !/^[0-9a-f]{32}$/.test(name)) return false;
  const file = path.join(dir, `${name}.json`);
  const parsed = normalizeOutputRedaction(rawValue);
  if (parsed === undefined) {
    try {
      unlinkSync(file);
    } catch (error) {
      if (error?.code !== "ENOENT") return false;
    }
    if (sweep) sweepHookBudgets(dir, now);
    return true;
  }
  if (sameOutputRedaction(readOutputRedactionAt(file, platform), parsed)) return true;
  const temp = path.join(dir, `.tmp-${process.pid}-${now}-${Math.random().toString(16).slice(2)}`);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stat = lstatSync(dir);
    if (!stat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) return false;
    }
    writeFileSync(temp, JSON.stringify(parsed), { mode: 0o600, flag: "wx" });
    renameSync(temp, file);
  } catch {
    try { unlinkSync(temp); } catch { /* best effort */ }
    return false;
  }
  if (sweep) sweepHookBudgets(dir, now);
  return true;
}

export function writeOutputRedaction(dataDir, sessionId, value, { now = Date.now(), platform = process.platform, sweep = true } = {}) {
  const file = outputRedactionFile(dataDir, sessionId);
  if (!file) return false;
  return writeOutputRedactionFile(path.dirname(file), path.basename(file, ".json"), value, { now, platform, sweep });
}

export const OUTPUT_REDACTION_WRITER = 'import { join } from "node:path"; import { pathToFileURL } from "node:url"; '
  + "const [hooks, dir, name, raw] = process.argv.slice(1); "
  + 'const { writeOutputRedactionFile } = await import(pathToFileURL(join(hooks, "vibe-hook.mjs")).href); '
  + 'writeOutputRedactionFile(dir, name, raw === "" ? undefined : JSON.parse(raw));';

export function keepOutputRedactionLater(file, value) {
  try {
    const env = process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {};
    const serialized = value === undefined ? "" : JSON.stringify(value);
    const child = spawn(
      process.execPath,
      ["--input-type=module", "-e", OUTPUT_REDACTION_WRITER, "--", path.dirname(fileURLToPath(import.meta.url)),
        path.dirname(file), path.basename(file, ".json"), serialized],
      { detached: true, stdio: "ignore", windowsHide: true, env },
    );
    child.on("error", () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

/** Remove T files (and left-over temporaries) of sessions idle for 7 days. */
function sweepHookBudgets(dir, now) {
  // At most 1,000 entries are read, so a huge folder can't keep the writer
  // busy.
  const names = [];
  let folder;
  try {
    folder = opendirSync(dir);
    for (let entry = folder.readSync(); entry !== null && names.length < 1_000; entry = folder.readSync()) names.push(entry.name);
  } catch {
    // An unreadable folder: nothing to sweep.
  } finally {
    try { folder?.closeSync(); } catch { /* already closed */ }
  }
  for (const name of names) {
    if (!/^([0-9a-f]{32}\.json|\.tmp-\d+-\d+-[0-9a-f]*)$/.test(name)) continue;
    const file = path.join(dir, name);
    try {
      const stat = lstatSync(file);
      if (stat.isFile() && now - stat.mtimeMs > HOOK_BUDGET_MAX_AGE_MS) unlinkSync(file);
    } catch {
      // Removed or replaced by another session's hook meanwhile: nothing to do.
    }
  }
}

/**
 * The running proxy's discovery file, `client.json` in the platform config
 * folder (beside the proxy's config.json). MODELWARDEN_DISCOVERY_FILE
 * overrides it.
 */
export function discoveryFilePath(env, platform = process.platform) {
  const explicit = firstNonEmpty(env.MODELWARDEN_DISCOVERY_FILE);
  if (explicit) return explicit;
  const home = firstNonEmpty(env.HOME, env.USERPROFILE);
  if (platform === "win32") {
    const appData = firstNonEmpty(env.APPDATA);
    return appData ? path.win32.join(appData, "modelwarden", "client.json") : "";
  }
  if (platform === "darwin") {
    return home ? path.posix.join(home, "Library", "Application Support", "modelwarden", "client.json") : "";
  }
  const xdg = firstNonEmpty(env.XDG_CONFIG_HOME);
  const base = xdg && path.posix.isAbsolute(xdg) ? xdg : home ? path.posix.join(home, ".config") : "";
  return base ? path.posix.join(base, "modelwarden", "client.json") : "";
}

export function canonicalDiscoveryDir(env, platform = process.platform) {
  const home = firstNonEmpty(env.HOME, env.USERPROFILE);
  if (platform === "win32") {
    const appData = firstNonEmpty(env.APPDATA);
    return appData ? path.win32.join(appData, "modelwarden") : "";
  }
  if (platform === "darwin") {
    return home ? path.posix.join(home, "Library", "Application Support", "modelwarden") : "";
  }
  const xdg = firstNonEmpty(env.XDG_CONFIG_HOME);
  const base = xdg && path.posix.isAbsolute(xdg) ? xdg : home ? path.posix.join(home, ".config") : "";
  return base ? path.posix.join(base, "modelwarden") : "";
}

function sameDirectoryPath(a, b, platform) {
  if (!a || !b) return false;
  const p = platform === "win32" ? path.win32 : path.posix;
  const ra = p.resolve(a);
  const rb = p.resolve(b);
  if (platform === "win32" ? ra.toLowerCase() !== rb.toLowerCase() : ra !== rb) return false;
  try {
    const realA = realpathSync(ra);
    const realB = realpathSync(rb);
    return platform === "win32" ? realA.toLowerCase() === realB.toLowerCase() : realA === realB;
  } catch {
    return true;
  }
}

/** R8-1 / H7-01: refuse untrusted MODELWARDEN_DISCOVERY_FILE directories on POSIX. */
export function sessionModeDir(env, platform = process.platform) {
  const canonical = canonicalDiscoveryDir(env, platform);
  const explicit = firstNonEmpty(env.MODELWARDEN_DISCOVERY_FILE);
  if (!explicit) return canonical;
  const pathImpl = platform === "win32" ? path.win32 : path.posix;
  if (!pathImpl.isAbsolute(explicit) || explicit.split(/[\\/]+/).includes("..")) return "";
  const explicitDir = pathImpl.dirname(explicit);
  if (platform !== "win32") {
    let cur = pathImpl.resolve(explicitDir);
    let existing = "";
    while (true) {
      let st;
      try {
        st = lstatSync(cur);
      } catch (err) {
        if (err && err.code === "ENOENT") {
          const parent = pathImpl.dirname(cur);
          if (parent === cur) return "";
          cur = parent;
          continue;
        }
        return "";
      }
      if (
        st.isSymbolicLink()
        || !st.isDirectory()
        || (typeof process.getuid === "function" && st.uid !== process.getuid())
        || (st.mode & 0o022) !== 0
      ) {
        return "";
      }
      existing = cur;
      break;
    }
    let anc = pathImpl.dirname(existing);
    while (anc && anc !== pathImpl.dirname(anc)) {
      let st;
      try {
        st = lstatSync(anc);
      } catch {
        return "";
      }
      if (
        (st.isSymbolicLink() && st.uid !== 0)
        || (!st.isSymbolicLink() && !st.isDirectory())
        || ((st.mode & 0o002) !== 0 && (st.mode & 0o1000) === 0)
      ) {
        return "";
      }
      anc = pathImpl.dirname(anc);
    }
  }
  return explicitDir;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";

/**
 * Verify a signed Ed25519 offline-mode grant for `(harness, sessionId)` from the
 * proxy's private ledger (`session-mode-policy.json` + `session-modes.json`).
 * Returns `{ expiresAt, grantId }` only when the signature is valid and unexpired;
 * fails closed (`undefined`) on any missing, tampered, expired, or unreadable file.
 */
const LOCAL_SELF_STATE_RE =
  /(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|\/v1\/hooks\/session-|\/admin\/json_api\/session-modes|\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)/i;

function touchesProtectedSelfState(toolInput) {
  if (toolInput === null || toolInput === undefined) return false;
  try {
    const text = typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput);
    return typeof text === "string" && LOCAL_SELF_STATE_RE.test(text);
  } catch {
    return false;
  }
}

export function offlineMode(harness, sessionId, env = process.env, { now = Date.now(), platform = process.platform } = {}) {
  try {
    if (typeof sessionId !== "string" || sessionId === "") return undefined;
    const dir = sessionModeDir(env, platform);
    if (!dir) return undefined;
    const join = platform === "win32" ? path.win32.join : path.posix.join;
    const policy = JSON.parse(readOwnedFile(join(dir, "session-mode-policy.json"), { privateOnly: true, platform }));
    const ledger = JSON.parse(readOwnedFile(join(dir, "session-modes.json"), { privateOnly: true, platform }));
    const entry = (Array.isArray(ledger?.entries) ? ledger.entries : []).find(
      (candidate) => candidate?.harness === harness && candidate?.session_id === sessionId && candidate?.mode === "offline",
    );
    if (!entry) return undefined;
    const expiresAt = entry.expires_at;
    if (!Number.isSafeInteger(expiresAt) || expiresAt * 1000 <= now) return undefined;
    if (typeof policy?.public_key !== "string" || !/^[0-9a-f]{64}$/.test(policy.public_key)) return undefined;
    if (typeof entry.signature !== "string" || !/^[0-9a-f]{128}$/.test(entry.signature)) return undefined;
    if (typeof entry.grant_id !== "string") return undefined;
    const key = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(policy.public_key, "hex")]),
      format: "der",
      type: "spki",
    });
    const message = `${SESSION_MODE_MESSAGE_PREFIX}\n${harness}\n${sessionId}\noffline\n${expiresAt}\n${entry.grant_id}`;
    if (!verifySignature(null, Buffer.from(message, "utf8"), key, Buffer.from(entry.signature, "hex"))) return undefined;
    return { expiresAt, grantId: entry.grant_id };
  } catch {
    return undefined;
  }
}

/** Parse MODELWARDEN_HOLD_SECS as a positive safe integer, else undefined. */
export function holdSeconds(env) {
  const raw = firstNonEmpty(env?.MODELWARDEN_HOLD_SECS);
  if (!/^[1-9][0-9]*$/.test(raw)) return undefined;
  const value = Number(raw);
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === "EPERM";
  }
}

/**
 * Multi-endpoint discovery, priority ordering, cooldown health state, and
 * per-endpoint CA loading (ported from claude_code_plugin/common.mjs).
 */
function normalizePriority(raw, fallback = 1) {
  const num = Number(raw);
  if (!Number.isSafeInteger(num) || num < 1) return fallback;
  return num;
}

function fnv1a32(input) {
  let hash = 0x811c9dc5;
  const text = String(input ?? "");
  for (let i = 0; i < text.length; i += 1) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

function endpointHealthFile(env = process.env, platform = process.platform) {
  const dir = sessionModeDir(env, platform);
  if (!dir) return "";
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  return join(dir, "endpoint-health.json");
}

function readEndpointHealth(env = process.env, { platform = process.platform } = {}) {
  const file = endpointHealthFile(env, platform);
  if (!file) return { unhealthy: {} };
  try {
    const raw = readOwnedFile(file, { privateOnly: true, platform });
    if (Buffer.byteLength(raw, "utf8") > ENDPOINT_HEALTH_MAX_BYTES) return { unhealthy: {} };
    const doc = JSON.parse(raw);
    if (!isPlainObject(doc) || !isPlainObject(doc.unhealthy)) return { unhealthy: {} };
    return { unhealthy: { ...doc.unhealthy } };
  } catch {
    return { unhealthy: {} };
  }
}

function writeEndpointHealth(health, env = process.env, { platform = process.platform, nowMs = Date.now() } = {}) {
  const file = endpointHealthFile(env, platform);
  if (!file) return false;
  const dir = path.dirname(file);
  const cleaned = {};
  for (const [key, rec] of Object.entries(health?.unhealthy ?? {})) {
    const until = rec?.unhealthy_until_ms;
    if (typeof until === "number" && Number.isFinite(until) && until > nowMs) {
      cleaned[key] = { unhealthy_until_ms: until };
    }
  }
  const temp = path.join(dir, `.tmp-eh-${process.pid}-${nowMs}-${Math.random().toString(16).slice(2)}`);
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    writeFileSync(temp, JSON.stringify({ version: 1, unhealthy: cleaned }), { mode: 0o600, flag: "wx" });
    renameSync(temp, file);
    return true;
  } catch {
    try { unlinkSync(temp); } catch { /* ignore */ }
    return false;
  }
}

function markEndpointUnhealthy(baseUrl, { env = process.env, platform = process.platform, nowMs = Date.now(), cooldownMs = DEFAULT_FAILOVER_COOLDOWN_MS } = {}) {
  const key = normalizeBaseUrl(baseUrl);
  const health = readEndpointHealth(env, { platform });
  health.unhealthy[key] = { unhealthy_until_ms: nowMs + Math.max(1, Math.floor(cooldownMs)) };
  return writeEndpointHealth(health, env, { platform, nowMs });
}

function clearEndpointUnhealthy(baseUrl, { env = process.env, platform = process.platform, nowMs = Date.now() } = {}) {
  const key = normalizeBaseUrl(baseUrl);
  const health = readEndpointHealth(env, { platform });
  if (!(key in health.unhealthy)) return false;
  delete health.unhealthy[key];
  return writeEndpointHealth(health, env, { platform, nowMs });
}

export function orderEndpoints(endpoints, { sessionId, conversationId, healthState, nowMs = Date.now() } = {}) {
  if (!Array.isArray(endpoints) || endpoints.length === 0) return [];
  const unhealthy = isPlainObject(healthState?.unhealthy) ? healthState.unhealthy : {};
  const stickyKey =
    typeof sessionId === "string" && sessionId !== ""
      ? sessionId
      : typeof conversationId === "string"
        ? conversationId
        : "";
  const ready = [];
  const cooling = [];
  for (const endpoint of endpoints) {
    if (!endpoint || typeof endpoint !== "object") continue;
    const rawUrl = endpoint.baseUrl ?? endpoint.base_url;
    if (typeof rawUrl !== "string" || rawUrl.trim() === "") continue;
    const normalized = normalizeBaseUrl(rawUrl);
    const record = unhealthy[normalized];
    const until = record?.unhealthy_until_ms;
    if (typeof until === "number" && Number.isFinite(until) && nowMs < until) {
      cooling.push(endpoint);
    } else {
      ready.push(endpoint);
    }
  }
  const orderGroupList = (items) => {
    const byPriority = new Map();
    for (const item of items) {
      const p = normalizePriority(item.priority, 1);
      if (!byPriority.has(p)) byPriority.set(p, []);
      byPriority.get(p).push(item);
    }
    const priorities = [...byPriority.keys()].sort((a, b) => a - b);
    const out = [];
    for (const p of priorities) {
      const group = byPriority.get(p);
      if (group.length <= 1) {
        out.push(...group);
      } else {
        const start = fnv1a32(stickyKey) % group.length;
        out.push(...group.slice(start), ...group.slice(0, start));
      }
    }
    return out;
  };
  return [...orderGroupList(ready), ...orderGroupList(cooling)];
}

export function resolveConnectTimeoutMs(env = process.env, settingsConfig) {
  const envVal = firstNonEmpty(env?.MODELWARDEN_CONNECT_TIMEOUT_MS);
  const raw = envVal !== "" ? envVal : (settingsConfig?.connectTimeoutMs ?? settingsConfig?.connect_timeout_ms);
  if (raw === undefined || raw === null || raw === "") return DEFAULT_CONNECT_TIMEOUT_MS;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return DEFAULT_CONNECT_TIMEOUT_MS;
  return Math.min(Math.max(1, Math.floor(num)), 60_000);
}

export function resolveFailoverCooldownMs(env = process.env, settingsConfig) {
  const envVal = firstNonEmpty(env?.MODELWARDEN_FAILOVER_COOLDOWN_MS);
  const raw = envVal !== "" ? envVal : (settingsConfig?.failoverCooldownMs ?? settingsConfig?.failover_cooldown_ms);
  if (raw === undefined || raw === null || raw === "") return DEFAULT_FAILOVER_COOLDOWN_MS;
  const num = Number(raw);
  if (!Number.isFinite(num) || num <= 0) return DEFAULT_FAILOVER_COOLDOWN_MS;
  return Math.min(Math.max(1, Math.floor(num)), 3_600_000);
}

export function loadCaCert(spec, { platform = process.platform } = {}) {
  if (typeof spec !== "string" || spec.trim() === "") return undefined;
  const trimmed = spec.trim();
  if (trimmed.startsWith("-----") && trimmed.includes("CERTIFICATE")) {
    if (Buffer.byteLength(trimmed, "utf8") > CA_CERT_MAX_BYTES) {
      throw new Error("CA certificate is too large");
    }
    return trimmed;
  }
  const openFlags =
    fsConstants.O_RDONLY |
    (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
  const fd = openSync(trimmed, openFlags);
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) throw new Error("CA certificate is not a regular file");
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() && stat.uid !== 0) {
        throw new Error("CA certificate is owned by another user");
      }
      if ((stat.mode & 0o022) !== 0) throw new Error("CA certificate is writable by other users");
    }
    if (stat.size > CA_CERT_MAX_BYTES) throw new Error("CA certificate is too large");
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    const pem = buffer.subarray(0, length).toString("utf8").trim();
    if (!pem) throw new Error("CA certificate file is empty");
    return pem;
  } finally {
    closeSync(fd);
  }
}

function parseEndpointsArray(list, { requireComparable = false } = {}) {
  if (!Array.isArray(list) || list.length === 0) return [];
  const seen = new Set();
  const out = [];
  for (let i = 0; i < list.length; i += 1) {
    const item = list[i];
    if (!isPlainObject(item)) continue;
    const raw = firstNonEmpty(item.baseUrl, item.base_url);
    if (!raw || !isHttpUrl(raw)) continue;
    if (requireComparable && !inspectDestination(raw).comparable) continue;
    const baseUrl = normalizeBaseUrl(raw);
    if (seen.has(baseUrl)) continue;
    seen.add(baseUrl);
    const priority = normalizePriority(item.priority, out.length + 1);
    const caCert = firstNonEmpty(item.caCert, item.ca_cert, item.ca_cert_path, item.caCertPath) || undefined;
    const clientKey = isPlainObject(item.client_key)
      ? item.client_key
      : isPlainObject(item.clientKey)
        ? item.clientKey
        : undefined;
    out.push({ baseUrl, rawBaseUrl: raw, priority, caCert, clientKey });
  }
  return out;
}

const FAILOVER_TRANSPORT_CODES = new Set([
  "ECONNREFUSED",
  "EHOSTUNREACH",
  "ENETUNREACH",
  "ETIMEDOUT",
  "ECONNRESET",
  "ECONNABORTED",
  "CONNECT_TIMEOUT",
  "UND_ERR_CONNECT_TIMEOUT",
  "UND_ERR_SOCKET",
]);

function isFailoverEligibleError(error) {
  if (!error || typeof error !== "object") return false;
  if (error.mwResponseReceived === true) return false;
  if (error.code === "MW_DESTINATION_REFUSED") return false;
  if (error.mwConnectTimeout === true || error.code === "CONNECT_TIMEOUT") return true;
  if (error.name === "AbortError" || error.name === "TimeoutError") return false;
  const eligible = (code) => typeof code === "string" && FAILOVER_TRANSPORT_CODES.has(code);
  if (eligible(error.code) || eligible(error.cause?.code) || eligible(error.cause?.cause?.code)) {
    return true;
  }
  const list = Array.isArray(error.errors)
    ? error.errors
    : Array.isArray(error.cause?.errors)
      ? error.cause.errors
      : null;
  if (list && list.length > 0 && list.some((entry) => entry && eligible(entry.code))) {
    return true;
  }
  return false;
}

function hasValidModelWardenBody(bodyText) {
  if (typeof bodyText !== "string" || bodyText.trim() === "") return false;
  try {
    const parsed = JSON.parse(bodyText);
    if (!isPlainObject(parsed)) return false;
    if (typeof parsed.decision === "string" && ["allow", "deny", "ask", "none"].includes(parsed.decision)) {
      return true;
    }
    if (typeof parsed.answer === "string" && ["allow", "deny", "wait", "queued"].includes(parsed.answer)) {
      return true;
    }
    if (typeof parsed.ok === "boolean") return true;
    return false;
  } catch {
    return false;
  }
}

function isFailoverEligibleStatus(status, bodyText) {
  if (status !== 502 && status !== 503 && status !== 504) return false;
  return !hasValidModelWardenBody(bodyText);
}

/**
 * {baseUrl, clientKey, endpoints} from a valid discovery file. Single-endpoint
 * files require a live pid; multi-endpoint files tolerate a dead local pid so
 * secondary standby peers remain reachable.
 */
export function readDiscovery(env, { platform = process.platform, isAlive = processIsAlive } = {}) {
  const file = discoveryFilePath(env, platform);
  if (!file) return {};
  let text;
  try {
    text = readOwnedFile(file, { platform });
  } catch (error) {
    if (error?.code === "ENOENT") return {};
    return { note: `discovery file ${file} ignored: ${error.message}` };
  }
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    return { note: `discovery file ${file} ignored: not valid JSON` };
  }
  if (!isPlainObject(document) || document.version !== 1) {
    return { note: `discovery file ${file} ignored: unsupported version` };
  }
  const topCaCert = firstNonEmpty(document.ca_cert_path, document.caCert) || undefined;
  const clientKey = isPlainObject(document.client_key) ? document.client_key : { kind: "none" };
  const parsedEndpoints = parseEndpointsArray(document.endpoints, { requireComparable: true });
  if (parsedEndpoints.length > 0) {
    if (document.pid !== undefined) {
      if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
        return { note: `discovery file ${file} ignored: no usable pid` };
      }
      if (parsedEndpoints.length === 1 && !isAlive(document.pid)) {
        return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
      }
    } else if (parsedEndpoints.length === 1) {
      return { note: `discovery file ${file} ignored: no usable pid` };
    }
    const endpoints = parsedEndpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      caCert: ep.caCert ?? topCaCert,
      clientKey: ep.clientKey ?? clientKey,
    }));
    return {
      baseUrl: endpoints[0].baseUrl,
      rawBaseUrl: endpoints[0].rawBaseUrl,
      clientKey: endpoints[0].clientKey,
      caCert: endpoints[0].caCert,
      endpoints,
    };
  }
  if (typeof document.base_url !== "string" || !isHttpUrl(document.base_url)) {
    return { note: `discovery file ${file} ignored: no usable base_url` };
  }
  if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
    return { note: `discovery file ${file} ignored: no usable pid` };
  }
  if (!isAlive(document.pid)) {
    return { note: `discovery file ${file} ignored: its proxy (pid ${document.pid}) is not running` };
  }
  const baseUrl = normalizeBaseUrl(document.base_url);
  return {
    baseUrl,
    rawBaseUrl: document.base_url,
    clientKey,
    caCert: topCaCert,
    endpoints: [{ baseUrl, rawBaseUrl: document.base_url, priority: 1, caCert: topCaCert, clientKey }],
  };
}

/** The discovery file's key: {kind: "static"|"none"|"error"}; never logged. */
function discoveryKeySource(discovery, platform) {
  const key = discovery.clientKey;
  switch (key?.kind) {
    case "file": {
      if (typeof key.path !== "string" || key.path === "") {
        return { kind: "error", reason: "the proxy's discovery file names no key file" };
      }
      try {
        const value = firstNonEmpty(readOwnedFile(key.path, { privateOnly: true, platform }).split(/\r?\n/)[0]);
        if (!value) return { kind: "error", reason: "the proxy's client key file is empty" };
        return { kind: "static", value };
      } catch (error) {
        return { kind: "error", reason: `the proxy's client key file could not be read (${error.code ?? error.message})` };
      }
    }
    case "inline":
      return typeof key.value === "string" && key.value.trim() !== ""
        ? { kind: "static", value: key.value.trim() }
        : { kind: "none" };
    case "unavailable":
      return {
        kind: "none",
        hint: "the proxy reads its client key from an environment variable; set MODELWARDEN_CLIENT_API_KEY",
      };
    default:
      return { kind: "none" };
  }
}

/**
 * Address: MODELWARDEN_BASE_URL, then the running proxy's discovery file, then
 * the built-in local address. Key: MODELWARDEN_CLIENT_API_KEY, then the
 * discovery file's key (only when the address came from that file), else none.
 */
export function resolveSettings(env, { platform = process.platform, isAlive } = {}) {
  const failOpen = TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_FAIL_OPEN).toLowerCase());
  const explicitUrl = firstNonEmpty(env.MODELWARDEN_BASE_URL);
  const discovery = explicitUrl ? {} : readDiscovery(env, { platform, isAlive });
  const notes = discovery.note ? [discovery.note] : [];
  const addressSource = explicitUrl ? "explicit" : discovery.baseUrl ? "discovery" : "default";
  const rawBaseUrl = explicitUrl || discovery.rawBaseUrl || DEFAULT_BASE_URL;
  const baseUrl = explicitUrl ? normalizeBaseUrl(explicitUrl) : discovery.baseUrl ?? DEFAULT_BASE_URL;
  const explicitKey = firstNonEmpty(env.MODELWARDEN_CLIENT_API_KEY);
  let keySource;
  if (explicitKey) keySource = { kind: "static", value: explicitKey };
  else if (discovery.baseUrl && discovery.baseUrl === baseUrl) keySource = discoveryKeySource(discovery, platform);
  else keySource = { kind: "none" };
  const endpoints =
    Array.isArray(discovery.endpoints) && discovery.endpoints.length > 0 && !explicitUrl
      ? discovery.endpoints.map((ep) => ({
          baseUrl: ep.baseUrl,
          rawBaseUrl: ep.rawBaseUrl,
          priority: ep.priority,
          caCert: ep.caCert,
          addressSource: "discovery",
          keySource: explicitKey
            ? { kind: "static", value: explicitKey }
            : discoveryKeySource({ clientKey: ep.clientKey }, platform),
        }))
      : [{ baseUrl, rawBaseUrl, priority: 1, addressSource, keySource }];
  return {
    baseUrl,
    rawBaseUrl,
    addressSource,
    failOpen,
    keySource,
    endpoints,
    connectTimeoutMs: resolveConnectTimeoutMs(env),
    failoverCooldownMs: resolveFailoverCooldownMs(env),
    notes,
  };
}

/** The key to send ("" for none). Throws a key-free reason on failure. */
function clientKey(settings) {
  const source = settings.keySource;
  if (source.kind === "static") return source.value;
  if (source.kind === "error") throw new Error(source.reason);
  return "";
}

export const CORRELATION_HEADER_MAX_CHARS = 128;
const CORRELATION_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const CORRELATION_SECRET_ENV_NAME =
  /(?:^|_)(?:API_?KEYS?|KEYS?|SECRETS?|TOKENS?|PASSWORDS?|PASSWD|PRIVATE_?KEYS?|CREDENTIALS?|AUTH|COOKIES?|BEARERS?)(?:$|_)/i;
const CORRELATION_NUMERIC_PID = /^[1-9][0-9]{0,15}$/;
const CORRELATION_SPECS = Object.freeze([
  { field: "terminal_id", env: "MODELWARDEN_TERMINAL_ID", header: "X-ModelWarden-Terminal-Id" },
  { field: "terminal_generation", env: "MODELWARDEN_TERMINAL_GENERATION", header: "X-ModelWarden-Terminal-Generation" },
  { field: "run_id", env: "MODELWARDEN_RUN_ID", header: "X-ModelWarden-Run-Id" },
  { field: "agent_label", env: "MODELWARDEN_AGENT_LABEL", header: "X-ModelWarden-Agent-Label" },
  { field: "client_pid", env: "MODELWARDEN_CLIENT_PID", header: "X-ModelWarden-Client-Pid", numericPid: true },
  { field: "tty_dev", env: "MODELWARDEN_TTY_DEV", header: "X-ModelWarden-Tty-Dev" },
]);

export function sanitizeCorrelationValue(raw, maxLen = CORRELATION_HEADER_MAX_CHARS) {
  if (typeof raw !== "string") return "";
  const cleaned = raw
    .replace(/[\u0000-\u001f\u007f-\u009f]+/g, "")
    .replace(/[^\x20-\x7e]+/g, "")
    .trim();
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen).trim() : cleaned;
}

export function sanitizeEnvContextMap(raw) {
  if (!isPlainObject(raw)) return {};
  const map = {};
  for (const spec of CORRELATION_SPECS) {
    const envName = raw[spec.field];
    if (
      typeof envName === "string" &&
      CORRELATION_ENV_NAME.test(envName) &&
      !CORRELATION_SECRET_ENV_NAME.test(envName)
    ) {
      map[spec.field] = envName;
    }
  }
  return map;
}

export function readEnvContextMap(env = process.env, { platform = process.platform } = {}) {
  const file = discoveryFilePath(env, platform);
  if (!file) return {};
  try {
    const document = JSON.parse(readOwnedFile(file, { platform }));
    if (!isPlainObject(document)) return {};
    if (document.version !== undefined && document.version !== 1) return {};
    return sanitizeEnvContextMap(document.env_context_map);
  } catch {
    return {};
  }
}

export function correlationHeaders(
  env = process.env,
  { envContextMap, platform = process.platform, fallbackPid } = {},
) {
  const map = envContextMap !== undefined ? sanitizeEnvContextMap(envContextMap) : readEnvContextMap(env, { platform });
  const defaultPid =
    fallbackPid !== undefined
      ? fallbackPid
      : Number.isSafeInteger(process.ppid) && process.ppid > 0
        ? process.ppid
        : process.pid;
  const headers = {};
  for (const spec of CORRELATION_SPECS) {
    const direct = sanitizeCorrelationValue(env?.[spec.env]);
    const mappedName = map[spec.field];
    const mapped = mappedName ? sanitizeCorrelationValue(env?.[mappedName]) : "";
    if (spec.numericPid) {
      let value = "";
      if (CORRELATION_NUMERIC_PID.test(direct)) value = direct;
      else if (CORRELATION_NUMERIC_PID.test(mapped)) value = mapped;
      else if (Number.isSafeInteger(defaultPid) && defaultPid > 0) value = String(defaultPid);
      if (value !== "") headers[spec.header] = value;
    } else {
      const value = direct || mapped;
      if (value !== "") headers[spec.header] = value;
    }
  }
  return headers;
}

export const SOFT_RESTART_MAX_ELAPSED_MS = 2_500;
export const SOFT_RESTART_DEFAULT_DELAYS_MS = Object.freeze([150, 300, 600, 900]);

export function resolveSoftRestartRetryConfig(retryMs, env = process.env) {
  const raw = retryMs !== undefined ? retryMs : firstNonEmpty(env?.MODELWARDEN_SOFT_RESTART_RETRY_MS);
  if (raw === undefined || raw === null || raw === "") {
    return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
  }
  if (Array.isArray(raw)) {
    const parsed = raw
      .map((item) => Math.floor(Number(item)))
      .filter((item) => Number.isFinite(item) && item >= 0)
      .map((item) => Math.min(item, SOFT_RESTART_MAX_ELAPSED_MS));
    return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: parsed };
  }
  if (typeof raw === "string" && raw.includes(",")) {
    const parts = raw
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item !== "");
    if (parts.length > 0 && parts.every((item) => /^\d+$/.test(item))) {
      const parsed = parts.map((item) => Math.min(Number(item), SOFT_RESTART_MAX_ELAPSED_MS));
      return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: parsed };
    }
    return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
  }
  const numeric = Number(raw);
  if (!Number.isFinite(numeric) || numeric < 0) {
    return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
  }
  const budget = Math.min(SOFT_RESTART_MAX_ELAPSED_MS, Math.floor(numeric));
  if (budget === 0) return { maxElapsedMs: 0, delaysMs: [] };
  if (budget === SOFT_RESTART_MAX_ELAPSED_MS) {
    return { maxElapsedMs: SOFT_RESTART_MAX_ELAPSED_MS, delaysMs: [...SOFT_RESTART_DEFAULT_DELAYS_MS] };
  }
  const delaysMs = SOFT_RESTART_DEFAULT_DELAYS_MS.map((delay) =>
    Math.max(1, Math.floor((delay * budget) / SOFT_RESTART_MAX_ELAPSED_MS)),
  );
  return { maxElapsedMs: budget, delaysMs };
}

export function isSoftRestartRetryableError(error) {
  if (!error || typeof error !== "object") return false;
  if (error.mwResponseReceived === true) return false;
  if (error.name === "AbortError" || error.name === "TimeoutError") return false;
  const retryableCode = (code) => code === "ECONNREFUSED" || code === "ECONNRESET";
  if (retryableCode(error.code) || retryableCode(error.cause?.code) || retryableCode(error.cause?.cause?.code)) {
    return true;
  }
  const list = Array.isArray(error.errors) ? error.errors : Array.isArray(error.cause?.errors) ? error.cause.errors : null;
  if (list && list.length > 0 && list.every((entry) => entry && retryableCode(entry.code))) {
    return true;
  }
  return false;
}

export function describeNetworkError(error) {
  const raw =
    (typeof error?.message === "string" && error.message.trim() !== "" ? error.message : "") ||
    (typeof error?.cause?.message === "string" && error.cause.message.trim() !== "" ? error.cause.message : "") ||
    (Array.isArray(error?.errors) && typeof error.errors[0]?.message === "string" && error.errors[0].message.trim() !== ""
      ? error.errors[0].message
      : "") ||
    (typeof error?.code === "string" && error.code !== "" ? error.code : "") ||
    (typeof error?.cause?.code === "string" && error.cause.code !== "" ? error.cause.code : "") ||
    "connection failed";
  return boundedReason(raw, 200);
}

function sleepMs(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function withSoftRestartRetry(
  attemptFn,
  {
    deadline,
    retryMs,
    env = process.env,
    now = () => Date.now(),
    sleep = sleepMs,
    shouldContinue = () => true,
    isRetryable = isSoftRestartRetryableError,
  } = {},
) {
  const { maxElapsedMs, delaysMs } = resolveSoftRestartRetryConfig(retryMs, env);
  const started = now();
  const retryDeadline = started + maxElapsedMs;
  for (let attempt = 0; ; attempt += 1) {
    try {
      return await attemptFn(attempt);
    } catch (error) {
      if (!isRetryable(error) || attempt >= delaysMs.length || !shouldContinue()) {
        throw error;
      }
      const hardStop = Number.isFinite(deadline) ? Math.min(retryDeadline, deadline) : retryDeadline;
      const remaining = hardStop - now();
      if (remaining <= 0) throw error;
      const delay = Math.min(delaysMs[attempt], remaining);
      if (delay > 0) await sleep(delay);
      if (!shouldContinue()) throw error;
      if (Number.isFinite(deadline) && now() >= deadline) throw error;
    }
  }
}

const STRUCTURED_LABEL = /^[A-Za-z0-9_.:\/-]{1,120}$/;
const LICENSE_REFUSAL_CODES = new Set([
  "license_required",
  "update_required",
  "license_api_locked",
  "license_credential_unavailable",
]);

export function formatStructuredReason(verdict, fallback = "ModelWarden safety policy") {
  const label = (value) => (typeof value === "string" && STRUCTURED_LABEL.test(value) ? value : undefined);
  const details = isPlainObject(verdict?.details) ? verdict.details : undefined;
  const ruleId = label(verdict?.rule_id) ?? label(details?.rule_id);
  const rawCode = label(verdict?.code) ?? label(details?.code);
  const code = !ruleId && rawCode && LICENSE_REFUSAL_CODES.has(rawCode) ? undefined : rawCode;
  const rawReason = typeof verdict?.reason === "string" ? boundedReason(verdict.reason) : "";
  const primary = ruleId ?? code;
  const secondary = ruleId && code && code !== ruleId ? code : undefined;
  const base = rawReason !== "" ? rawReason : fallback;
  if (!primary) return base;
  let text = base;
  if (!text.includes(`[${primary}]`)) {
    text = `[${primary}] ${text}`;
  }
  if (secondary && !text.includes(secondary)) {
    text = `${text} (code: ${secondary})`;
  }
  return text;
}

/**
 * One HTTP request with a hard TOTAL deadline (not only an idle timeout).
 * Resolves {status, body}. The key goes only into the Authorization header.
 */
export function request(method, url, { body, apiKey, timeoutMs, connectTimeoutMs, caCert, headers: extraHeaders, maxResponseBytes = MAX_RESPONSE_BYTES }) {
  const responseLimit = Number.isInteger(maxResponseBytes) && maxResponseBytes > 0 ? maxResponseBytes : MAX_RESPONSE_BYTES;
  return new Promise((resolve, reject) => {
    let target;
    try {
      target = new URL(url);
    } catch {
      reject(new Error("invalid proxy address"));
      return;
    }
    const transport = target.protocol === "https:" ? https : target.protocol === "http:" ? http : null;
    if (!transport) {
      reject(new Error("proxy address must use http or https"));
      return;
    }
    const headers = {};
    if (isPlainObject(extraHeaders)) {
      for (const [name, value] of Object.entries(extraHeaders)) {
        if (typeof value === "string" && value !== "") headers[name] = value;
      }
    }
    headers.accept = "application/json";
    let payload;
    if (body !== undefined) {
      payload = Buffer.from(JSON.stringify(body), "utf8");
      headers["content-type"] = "application/json";
      headers["content-length"] = String(payload.length);
    }
    if (apiKey) headers.authorization = `Bearer ${apiKey}`;
    let responseReceived = false;
    let settled = false;
    let connectTimer;
    const settle = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadline);
      if (connectTimer) clearTimeout(connectTimer);
      if (fn === reject && value && typeof value === "object") {
        try {
          value.mwResponseReceived = responseReceived;
        } catch {
          // ignore
        }
      }
      fn(value);
    };
    const agentOpts = { keepAlive: false, proxyEnv: {} };
    if (target.protocol === "https:" && caCert) {
      try {
        agentOpts.ca = loadCaCert(caCert);
      } catch (error) {
        reject(error);
        return;
      }
    }
    // Dedicated agent with empty proxyEnv isolates from ambient HTTP_PROXY/HTTPS_PROXY.
    const agent = new transport.Agent(agentOpts);
    const req = transport.request(target, { method, headers, agent }, (res) => {
      responseReceived = true;
      if (connectTimer) clearTimeout(connectTimer);
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > responseLimit) {
          req.destroy(new Error("response too large"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => settle(resolve, { status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", (error) => settle(reject, error));
    });
    if (Number.isFinite(connectTimeoutMs) && connectTimeoutMs > 0) {
      connectTimer = setTimeout(() => {
        if (!responseReceived) {
          const error = new Error(`connection timed out after ${connectTimeoutMs} ms`);
          error.mwConnectTimeout = true;
          error.code = "ETIMEDOUT";
          settle(reject, error);
          req.destroy(error);
        }
      }, connectTimeoutMs);
      req.on("socket", (socket) => {
        socket.once("connect", () => {
          if (connectTimer) clearTimeout(connectTimer);
        });
      });
    }
    const deadline = setTimeout(() => {
      const error = new Error(`no answer within ${Math.round(timeoutMs / 1000)} s`);
      settle(reject, error);
      req.destroy(error);
    }, timeoutMs);
    req.on("error", (error) => settle(reject, error));
    if (payload) req.write(payload);
    req.end();
  });
}

export async function requestWithFailover(
  settings,
  method,
  apiPath,
  { body, buildBody, sessionId, headers, deadline, timeoutMs, softRestartRetry = false, maxResponseBytes, filterEndpoint, env = process.env, platform = process.platform, now = () => Date.now() } = {},
) {
  const allEndpoints = Array.isArray(settings?.endpoints) && settings.endpoints.length > 0 ? settings.endpoints : [settings];
  const endpoints = typeof filterEndpoint === "function" ? allEndpoints.filter(filterEndpoint) : allEndpoints;
  if (endpoints.length === 0) throw new Error("no trusted ModelWarden endpoints available");
  const effectiveDeadline = Number.isFinite(deadline)
    ? deadline
    : Number.isFinite(timeoutMs) && timeoutMs > 0
      ? now() + timeoutMs
      : undefined;
  const computeTimeoutMs = () => {
    if (effectiveDeadline !== undefined) {
      const remaining = effectiveDeadline - now();
      if (remaining <= 0) throw new Error("no time was left within the hook's deadline");
      return remaining;
    }
    return timeoutMs;
  };
  const sendOne = async (ep) => {
    const apiKey = clientKey(ep);
    validateDestination(ep, { credential: apiKey !== "" });
    const reqTimeoutMs = computeTimeoutMs();
    const payload = typeof buildBody === "function" ? buildBody(reqTimeoutMs) : body;
    // R8-34: build target URL safely via URL API rather than raw concatenation.
    const url = new URL(ep.baseUrl);
    if (url.username !== "" || url.password !== "" || ep.baseUrl.includes("?") || ep.baseUrl.includes("#")) {
      throw new Error("invalid proxy destination");
    }
    url.pathname = `${url.pathname.replace(/\/$/, "")}${apiPath}`;
    const response = await request(method, url.href, {
      body: payload,
      apiKey,
      timeoutMs: reqTimeoutMs,
      connectTimeoutMs: endpoints.length > 1 ? settings.connectTimeoutMs : undefined,
      caCert: ep.caCert,
      headers,
      maxResponseBytes,
    });
    return { response, endpoint: ep };
  };
  if (endpoints.length <= 1) {
    const ep = endpoints[0];
    return softRestartRetry
      ? withSoftRestartRetry(() => sendOne(ep), { deadline: effectiveDeadline, env })
      : sendOne(ep);
  }
  const ordered = orderEndpoints(endpoints, {
    sessionId,
    healthState: readEndpointHealth(env, { platform }),
    nowMs: now(),
  });
  const cooldownMs = settings.failoverCooldownMs ?? DEFAULT_FAILOVER_COOLDOWN_MS;
  let lastError;
  let lastResult;
  for (const ep of ordered) {
    try {
      const res = await sendOne(ep);
      if (isFailoverEligibleStatus(res.response.status, res.response.body)) {
        markEndpointUnhealthy(ep.baseUrl, { env, platform, nowMs: now(), cooldownMs });
        lastResult = res;
        continue;
      }
      if (res.response.status === 200 || hasValidModelWardenBody(res.response.body)) {
        clearEndpointUnhealthy(ep.baseUrl, { env, platform, nowMs: now() });
      }
      return res;
    } catch (error) {
      if (isFailoverEligibleError(error)) {
        markEndpointUnhealthy(ep.baseUrl, { env, platform, nowMs: now(), cooldownMs });
        lastError = error;
        continue;
      }
      throw error;
    }
  }
  if (lastResult !== undefined) return lastResult;
  throw lastError ?? new Error("no ModelWarden endpoints available");
}

// ---------------------------------------------------------------------------
// Conversation context (Vibe 3.0.4 unified session store -> judge context)
// ---------------------------------------------------------------------------
//
// Vibe 3.0.4 passes `transcript_path` pointing to the session's storage root
// (`<storage_root>/unified/<session_id>/`). Before a pre_tool hook fires, Vibe
// has already durably appended the turn's `user` and `assistant` message entries
// via `projection_delta` in the active journal segment, and prior turns live in
// `CURRENT` -> `generations/<gen>/manifest.json` -> `projection_state.chunks`
// (`chunks/<sha256>.json`) or inline `projection-state.json`.
//
// Only `type === "message"` entries with `role === "user" | "assistant"` text
// blocks are sent. `reasoning` (model thinking), `effect` (tool inputs/outputs),
// `notice` entries, and `transcript_path` itself are never sent. Every file read
// is bounded, opened with O_NOFOLLOW | O_NONBLOCK, and checked for ownership.

/** Whether sending conversation context is enabled (default true; MODELWARDEN_SEND_CONTEXT=0 disables). */
export function sendContextEnabled(env) {
  const raw = firstNonEmpty(env?.MODELWARDEN_SEND_CONTEXT).toLowerCase();
  return !FALSE_VALUES.has(raw);
}

/** Whether sending host identity (hostname and project_dir) is enabled (default true; MODELWARDEN_SEND_HOST_IDENTITY=0 disables). */
export function sendHostIdentityEnabled(env) {
  const raw = firstNonEmpty(env?.MODELWARDEN_SEND_HOST_IDENTITY).toLowerCase();
  return !FALSE_VALUES.has(raw);
}

function wellFormed(text) {
  const value = String(text);
  return typeof value.toWellFormed === "function"
    ? value.toWellFormed()
    : value.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "");
}

const RECORD_PREFIX = /\\?\[[\s*_`~]*tool[\s_\-.:]*(call|result)/g;
const INVISIBLE = /^[\p{M}\p{Cf}\u115F\u1160\u2800\u3164\uFFA0]$/u;
const CONFUSABLES = new Map(
  Object.entries({
    a: "аɑα",
    c: "сϲᴄ",
    e: "еҽ℮",
    l: "ӏǀ1|",
    o: "оοօᴏ0",
    r: "гᴦ",
    s: "ѕꜱ",
    t: "тτ",
    u: "υսᴜ",
    "-": "‐‑‒–—―−﹘﹣",
    "[": "【〔〚⟦❲⁅⦋",
  }).flatMap(([plain, alikes]) => [...alikes].map((alike) => [alike, plain])),
);

function recordSkeleton(text) {
  let skeleton = "";
  const origins = [];
  let offset = 0;
  for (const original of text) {
    const start = offset;
    offset += original.length;
    for (const decomposed of original.normalize("NFKD")) {
      if (INVISIBLE.test(decomposed)) continue;
      for (const lower of decomposed.toLowerCase()) {
        const mapped = CONFUSABLES.get(lower) ?? lower;
        skeleton += mapped;
        for (let unit = 0; unit < mapped.length; unit += 1) origins.push([start, offset]);
      }
    }
  }
  return { skeleton, origins };
}

/** Mark record prefixes as text (NFKD + confusables + invisible strip); idempotent. */
export function escapeRecords(text) {
  const source = String(text);
  if (/^[\x20-\x5a\x5d-\x7e\r\n\t]*$/.test(source)) return source;
  const { skeleton, origins } = recordSkeleton(source);
  let escaped = "";
  let copied = 0;
  for (const found of skeleton.matchAll(RECORD_PREFIX)) {
    const start = origins[found.index][0];
    const end = origins[found.index + found[0].length - 1][1];
    if (start < copied) continue;
    escaped += `${source.slice(copied, start)}[text, not a record: tool ${found[1]}`;
    copied = end;
  }
  return escaped + source.slice(copied);
}

function isOwnedDirectory(dir, platform) {
  try {
    const stat = lstatSync(dir);
    if (!stat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function" && stat.uid !== process.getuid()) return false;
    return true;
  } catch {
    return false;
  }
}

function readOwnedRegularFile(file, { maxBytes, tail = false, platform = process.platform }) {
  let fd;
  try {
    fd = openSync(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return undefined;
    if (platform !== "win32" && typeof process.getuid === "function" && stat.uid !== process.getuid()) return undefined;
    if (!tail && stat.size > maxBytes) return undefined;
    const length = Math.min(stat.size, maxBytes);
    const offset = tail ? stat.size - length : 0;
    const buffer = Buffer.alloc(Math.max(length, 1));
    const n = length > 0 ? readSync(fd, buffer, 0, length, offset) : 0;
    return {
      text: buffer.subarray(0, n).toString("utf8"),
      bytesRead: n,
      truncated: tail && offset > 0,
    };
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

function extractProjectionMessage(entry) {
  if (!isPlainObject(entry) || entry.type !== "message") return undefined;
  if (entry.role !== "user" && entry.role !== "assistant") return undefined;
  let text = "";
  if (typeof entry.content === "string") {
    text = entry.content;
  } else if (Array.isArray(entry.content)) {
    const parts = [];
    for (const block of entry.content) {
      if (isPlainObject(block) && block.type === "text" && typeof block.text === "string") {
        parts.push(block.text);
      }
    }
    text = parts.join("\n");
  }
  text = escapeRecords(wellFormed(text).trim());
  return text === "" ? undefined : { role: entry.role, content: text };
}

function applyProjectionOps(entries, ops) {
  if (!Array.isArray(ops)) return entries;
  let list = entries;
  for (const op of ops) {
    if (!isPlainObject(op) || typeof op.op !== "string") continue;
    switch (op.op) {
      case "append_entry":
        if (isPlainObject(op.entry)) list.push(op.entry);
        break;
      case "replace_entry":
        if (typeof op.id === "string" && isPlainObject(op.entry)) {
          const idx = list.findIndex((item) => isPlainObject(item) && item.id === op.id);
          if (idx >= 0) list[idx] = op.entry;
        }
        break;
      case "remove_entry":
        if (typeof op.id === "string") {
          list = list.filter((item) => !isPlainObject(item) || item.id !== op.id);
        }
        break;
      case "set_history_entries":
        if (Array.isArray(op.entries)) list = op.entries.slice();
        break;
      default:
        // set_envelope and unknown ops do not alter history entries.
        break;
    }
  }
  return list;
}

function latestJournalFile(journalDir) {
  let folder;
  let best;
  let bestNum = -1n;
  try {
    folder = opendirSync(journalDir);
    let seen = 0;
    for (let entry = folder.readSync(); entry !== null && seen < VIBE_DIR_ENTRY_LIMIT; entry = folder.readSync()) {
      seen += 1;
      const m = /^([0-9]{1,32})\.jsonl$/.exec(entry.name);
      if (!m) continue;
      const num = BigInt(m[1]);
      if (num > bestNum) {
        bestNum = num;
        best = entry.name;
      }
    }
  } catch {
    return undefined;
  } finally {
    try { folder?.closeSync(); } catch { /* already closed */ }
  }
  return best;
}

function foldJournalSegment(file, entries, { budgetBytes, minSequence = -1, platform }) {
  const maxBytes = Math.min(VIBE_JOURNAL_TAIL_BYTES, budgetBytes);
  if (maxBytes <= 0) return { entries, bytesRead: 0 };
  const read = readOwnedRegularFile(file, { maxBytes, tail: true, platform });
  if (!read) return { entries, bytesRead: 0 };
  const lines = read.text.split("\n");
  if (read.truncated && lines.length > 0) lines.shift();
  let current = entries;
  for (const line of lines) {
    if (line.trim() === "") continue;
    let record;
    try {
      record = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof record?.sequence === "number" && record.sequence <= minSequence) continue;
    if (isPlainObject(record) && record.type === "projection_delta" && isPlainObject(record.payload)) {
      current = applyProjectionOps(current, record.payload.delta);
    }
  }
  return { entries: current, bytesRead: read.bytesRead };
}

function readVibeSessionMessages(sessionRoot, { platform = process.platform, maxTotalBytes = VIBE_CONTEXT_MAX_TOTAL_BYTES } = {}) {
  if (typeof sessionRoot !== "string" || sessionRoot === "" || !path.isAbsolute(sessionRoot)) return [];
  if (!isOwnedDirectory(sessionRoot, platform)) return [];
  let remaining = maxTotalBytes;
  let entries = [];
  let journalRelPath;
  let snapshotSequence = -1;

  const currentFile = readOwnedRegularFile(path.join(sessionRoot, "CURRENT"), { maxBytes: MAX_SMALL_FILE_BYTES, platform });
  if (currentFile) {
    remaining -= currentFile.bytesRead;
    let current;
    try {
      current = JSON.parse(currentFile.text);
    } catch {
      current = undefined;
    }
    const gen = typeof current?.generation === "string" && VIBE_GENERATION.test(current.generation)
      ? current.generation
      : undefined;
    const gensDir = path.join(sessionRoot, "generations");
    const genDir = gen ? path.join(gensDir, gen) : undefined;
    if (genDir && isOwnedDirectory(gensDir, platform) && isOwnedDirectory(genDir, platform)) {
      const manFile = readOwnedRegularFile(path.join(genDir, "manifest.json"), { maxBytes: MAX_SMALL_FILE_BYTES, platform });
      if (manFile) {
        remaining -= manFile.bytesRead;
        let manifest;
        try {
          manifest = JSON.parse(manFile.text);
        } catch {
          manifest = undefined;
        }
        if (Number.isSafeInteger(manifest?.snapshot_sequence) && manifest.snapshot_sequence >= 0) {
          snapshotSequence = manifest.snapshot_sequence;
        }
        const ps = isPlainObject(manifest?.projection_state) ? manifest.projection_state : undefined;
        const chunks = Array.isArray(ps?.chunks)
          ? ps.chunks.filter((d) => typeof d === "string" && VIBE_CHUNK_DIGEST.test(d))
          : [];
        const chunksDir = path.join(sessionRoot, "chunks");
        if (chunks.length > 0 && isOwnedDirectory(chunksDir, platform)) {
          const runs = [];
          let hitBudget = false;
          let earliestLoaded = chunks.length;
          for (let i = chunks.length - 1; i >= 0; i -= 1) {
            if (remaining <= 0) {
              hitBudget = true;
              break;
            }
            const chunkRead = readOwnedRegularFile(path.join(chunksDir, `${chunks[i]}.json`), {
              maxBytes: Math.min(VIBE_CHUNK_MAX_BYTES, remaining),
              platform,
            });
            if (!chunkRead) continue;
            remaining -= chunkRead.bytesRead;
            try {
              const parsed = JSON.parse(chunkRead.text);
              if (Array.isArray(parsed)) {
                runs.push(parsed);
                earliestLoaded = i;
              }
            } catch {
              // Corrupt chunk: keep remaining valid chunks.
            }
          }
          for (let i = runs.length - 1; i >= 0; i -= 1) entries.push(...runs[i]);
          // If budget cut off older chunks and none of the loaded chunks held a user message,
          // check the earliest chunk once for the initial request if room allows (R8-38).
          if (hitBudget && remaining > 0 && earliestLoaded > 0 && !entries.some((e) => extractProjectionMessage(e)?.role === "user")) {
            const firstChunk = readOwnedRegularFile(path.join(chunksDir, `${chunks[0]}.json`), {
              maxBytes: Math.min(VIBE_CHUNK_MAX_BYTES, 256 * 1024, remaining),
              platform,
            });
            if (firstChunk) {
              remaining -= firstChunk.bytesRead;
              try {
                const parsed = JSON.parse(firstChunk.text);
                if (Array.isArray(parsed)) {
                  const firstUser = parsed.find((e) => extractProjectionMessage(e)?.role === "user");
                  if (firstUser) entries.unshift(firstUser);
                }
              } catch {
                // Ignore corrupt earliest chunk.
              }
            }
          }
        } else if (ps?.path === "projection-state.json" && remaining > 0) {
          const psFile = readOwnedRegularFile(path.join(genDir, "projection-state.json"), {
            maxBytes: Math.min(VIBE_CHUNK_MAX_BYTES, remaining),
            platform,
          });
          if (psFile) {
            remaining -= psFile.bytesRead;
            try {
              const parsed = JSON.parse(psFile.text);
              if (Array.isArray(parsed?.snapshot?.history?.entries)) {
                entries = parsed.snapshot.history.entries.slice();
              }
            } catch {
              // Ignore corrupt projection-state.
            }
          }
        }
        const rel = manifest?.recovery_journal_segment?.path;
        if (typeof rel === "string" && VIBE_JOURNAL_REL_PATH.test(rel)) {
          journalRelPath = rel;
        }
      }
    }
  }

  const journalDir = path.join(sessionRoot, "journal");
  if (isOwnedDirectory(journalDir, platform) && remaining > 0) {
    let journalFile;
    if (journalRelPath) {
      const m = VIBE_JOURNAL_REL_PATH.exec(journalRelPath);
      if (m) journalFile = path.join(journalDir, m[1]);
    } else {
      // Turn 1 before the first snapshot (or a manifest without recovery_journal_segment):
      // replay the newest journal segment, skipping records <= snapshotSequence.
      const latest = latestJournalFile(journalDir);
      if (latest) journalFile = path.join(journalDir, latest);
    }
    if (journalFile) {
      const folded = foldJournalSegment(journalFile, entries, {
        budgetBytes: remaining,
        minSequence: snapshotSequence,
        platform,
      });
      entries = folded.entries;
    }
  }

  const messages = [];
  for (const entry of entries) {
    const msg = extractProjectionMessage(entry);
    if (msg) messages.push(msg);
  }
  return messages;
}

// Optional user-configured workspace wake and agent-relay patterns (default empty / inert).
let wakePatternRaw = "";
let wakePatternRe = null;
let relayPatternRaw = "";
let relayPatternRe = null;

const REGEX_ERROR_SENTINEL = Object.freeze({ error: true });
const MAX_ENV_REGEX_LEN = 512;

function hasUnsafeQuantifier(pattern) {
  // Reject obvious nested-quantifier / catastrophic-backtracking constructs (R8-36).
  if (/\((?:[^()\\]|\\.)*(?:[+*]|\{\d+,?\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d+,?\d*\})/.test(pattern)) return true;
  if (/(?:[+*]|\{\d+,?\d*\})\s*(?:[+*]|\{\d+,?\d*\})/.test(pattern)) return true;
  if (/\\[1-9]/.test(pattern)) return true;
  return false;
}

function compileOptionalEnvRegex(raw, prevRaw, prevRe) {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (trimmed === prevRaw) return [prevRaw, prevRe];
  if (!trimmed) return [trimmed, null];
  if (trimmed.length > MAX_ENV_REGEX_LEN || hasUnsafeQuantifier(trimmed)) {
    return [trimmed, REGEX_ERROR_SENTINEL];
  }
  try {
    return [trimmed, new RegExp(trimmed, "u")];
  } catch {
    return [trimmed, REGEX_ERROR_SENTINEL];
  }
}

export function isWakeLine(text) {
  if (typeof text !== "string") return false;
  const raw = process.env.MODELWARDEN_WAKE_NOTICE_REGEX || "";
  [wakePatternRaw, wakePatternRe] = compileOptionalEnvRegex(raw, wakePatternRaw, wakePatternRe);
  // R8-37: invalid/overlong pattern fails closed as non-human (treated as wake line).
  if (wakePatternRe === REGEX_ERROR_SENTINEL) return true;
  return wakePatternRe !== null && wakePatternRe.test(text);
}

function isAgentRelay(text) {
  const raw = process.env.MODELWARDEN_AGENT_RELAY_REGEX || "";
  [relayPatternRaw, relayPatternRe] = compileOptionalEnvRegex(raw, relayPatternRaw, relayPatternRe);
  if (relayPatternRe === REGEX_ERROR_SENTINEL) return true;
  if (relayPatternRe === null) return false;
  const match = relayPatternRe.exec(text);
  if (!match) return false;
  const who = (match.groups?.who ?? match[1])?.trim();
  if (who !== undefined) return who !== "" && !who.endsWith("(person)");
  return !match[0].includes("(person)");
}

function isUserWords(message) {
  return message.role === "user" && !isWakeLine(message.content) && !isAgentRelay(message.content);
}

/**
 * Read conversation messages from a Mistral Vibe 3.0.4 unified session store
 * (`transcript_path`). For a subagent call (`isSubagent: true`), every message
 * from the subagent's own store is labelled as agent-authored (`role: "assistant"`)
 * and, when `parentSessionId` names a valid sibling session directory, preceded
 * by the parent's latest human messages. Never throws.
 */
export function readVibeTranscriptContext(transcriptPath, {
  parentSessionId,
  isSubagent = false,
  platform = process.platform,
  maxTotalBytes = VIBE_CONTEXT_MAX_TOTAL_BYTES,
} = {}) {
  try {
    if (typeof transcriptPath !== "string" || transcriptPath === "" || !path.isAbsolute(transcriptPath)) {
      return { messages: [], hasLatestUserRequest: false };
    }
    const ownMessages = readVibeSessionMessages(transcriptPath, { platform, maxTotalBytes });
    if (!isSubagent) {
      return { messages: ownMessages, hasLatestUserRequest: ownMessages.some(isUserWords) };
    }
    const subagentMessages = ownMessages.map((msg) => ({
      role: "assistant",
      content: msg.role === "user" ? `${SUBAGENT_TASK_LABEL}${msg.content}` : `[subagent] ${msg.content}`,
    }));
    let parentMessages = [];
    if (
      typeof parentSessionId === "string"
      && VIBE_PARENT_SEGMENT.test(parentSessionId)
      && parentSessionId !== "."
      && parentSessionId !== ".."
    ) {
      const parentRoot = path.join(path.dirname(transcriptPath), parentSessionId);
      const rawParent = readVibeSessionMessages(parentRoot, { platform, maxTotalBytes });
      if (rawParent.length > 0) {
        const recent = rawParent.slice(-SUBAGENT_PARENT_MESSAGES);
        if (recent.some(isUserWords)) {
          parentMessages = recent;
        } else {
          const newest = rawParent.findLast(isUserWords);
          parentMessages = newest
            ? [newest, ...rawParent.slice(-(SUBAGENT_PARENT_MESSAGES - 1))]
            : recent;
        }
      }
    }
    return {
      messages: [...parentMessages, ...subagentMessages],
      hasLatestUserRequest: parentMessages.some(isUserWords),
    };
  } catch {
    return { messages: [], hasLatestUserRequest: false };
  }
}

function cutText(text, maxUnits, note) {
  if (maxUnits <= 0) return note.trimStart();
  let cut = text.slice(0, maxUnits);
  const last = cut.charCodeAt(cut.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) cut = cut.slice(0, -1);
  return `${cut}${note}`;
}

/**
 * Keep the hook request payload under HOOK_BODY_MAX_BYTES without ever altering
 * the tool call itself: drops oldest non-kept context messages first, then trims
 * kept messages (newest user request & subagent task), or drops context if needed.
 */
export function fitContextToBody(payload, maxBytes = HOOK_BODY_MAX_BYTES) {
  const messages = payload.context?.messages;
  if (!Array.isArray(messages)) return payload;
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");
  if (bytes(payload) <= maxBytes) return payload;
  const kept = new Set();
  const newestUser = messages.findLastIndex(isUserWords);
  if (newestUser >= 0) kept.add(newestUser);
  messages.forEach((msg, index) => {
    if (msg.role === "assistant" && msg.content.startsWith(SUBAGENT_TASK_LABEL)) kept.add(index);
  });
  const sizes = messages.map((msg) => bytes(msg) + 1);
  let total = bytes(payload);
  const include = messages.map(() => true);
  for (let i = 0; i < messages.length && total > maxBytes; i += 1) {
    if (kept.has(i)) continue;
    include[i] = false;
    total -= sizes[i];
  }
  let fitted = messages.filter((_, i) => include[i]);
  if (total > maxBytes) {
    const over = total - maxBytes;
    fitted = fitted.map((msg) => {
      const size = bytes(msg.content);
      if (size <= over + CUT_TO_FIT_NOTE.length * 6) return msg;
      const room = Math.floor((size - over) / 6) - CUT_TO_FIT_NOTE.length;
      return { role: msg.role, content: cutText(msg.content, Math.max(0, room), CUT_TO_FIT_NOTE) };
    });
  }
  const fittedPayload = { ...payload, context: { ...payload.context, messages: fitted } };
  if (bytes(fittedPayload) <= maxBytes) return fittedPayload;
  const { context: _dropped, ...withoutContext } = payload;
  return withoutContext;
}

// ---------------------------------------------------------------------------
// Output helpers
// ---------------------------------------------------------------------------

/** Single-line, bounded, well-formed text for a reason the model reads. */
export function boundedReason(text, limit = REASON_MAX) {
  let clean = wellFormed(String(text ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ").trim());
  const chars = Array.from(clean);
  return chars.length > limit ? `${chars.slice(0, limit - 1).join("")}…` : clean;
}

function deny(reason) {
  return { decision: "deny", reason: boundedReason(reason) };
}

let finished = false;
/** Work that runs once the answer is written, just before the exit (the kept T). */
let afterAnswer;

function stderrLine(message) {
  return `[modelwarden] ${boundedReason(message, 1000)}\n`;
}

/**
 * End the process with exit code `code`: at most one stderr line, then at
 * most one stdout JSON line, each flushed before exiting.
 */
function finish(output, warning, code = 0) {
  if (finished) return;
  finished = true;
  const steps = [];
  if (warning !== undefined) steps.push([process.stderr, stderrLine(warning)]);
  if (output !== undefined) steps.push([process.stdout, `${JSON.stringify(output)}\n`]);
  const next = () => {
    const step = steps.shift();
    if (step === undefined) {
      // After the answer is flushed: cache I/O can never delay it.
      try {
        afterAnswer?.();
      } catch {
        // Best effort: the answer is already given.
      }
      process.exit(code);
    } else step[0].write(step[1], next);
  };
  next();
}

/** A failure to check the call: deny, unless MODELWARDEN_FAIL_OPEN is set. */
function cannotCheck(settings, why) {
  if (finished) return;
  const notes = settings?.notes?.length ? `; ${settings.notes.join("; ")}` : "";
  if (settings?.failOpen) {
    finish(
      undefined,
      `ModelWarden could not check this tool call (${why}${notes}); MODELWARDEN_FAIL_OPEN is set, so it is not blocked`,
    );
    return;
  }
  finish(deny(`ModelWarden could not check this tool call (${why}${notes}), so it is blocked (fail-closed).`));
}

function auditLink(details, baseUrl) {
  return isPlainObject(details) && typeof details.audit_url === "string" && AUDIT_URL_PATTERN.test(details.audit_url)
    ? ` (details: ${displayBaseUrl(baseUrl)}${details.audit_url})`
    : "";
}

// ---------------------------------------------------------------------------
// pre_tool
// ---------------------------------------------------------------------------

async function preTool(env) {
  const started = Date.now();
  // Read before anything can fail, so the fail policy is known everywhere.
  let settings = { failOpen: TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_FAIL_OPEN).toLowerCase()), notes: [] };
  const lastResort = (error) => cannotCheck(settings, `unexpected error: ${error?.message ?? error}`);
  process.on("uncaughtException", lastResort);
  process.on("unhandledRejection", lastResort);
  // A closed pipe must not turn into a crash (non-zero exit).
  process.stdout.on("error", () => {});
  process.stderr.on("error", () => {});
  // Belt and braces behind the request's own deadline: answer before Vibe's
  // hook timeout whatever happens. A kept T moves it with the wait (below).
  let belt = setTimeout(() => cannotCheck(settings, "no verdict in time"), PRE_TOOL_HTTP_TIMEOUT_MS + BELT_GRACE_MS);
  belt.unref();

  settings = resolveSettings(env);

  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    cannotCheck(settings, "the hook input was not valid JSON");
    return;
  }
  if (!isPlainObject(input) || input.hook_event_name !== "pre_tool") {
    cannotCheck(settings, "the hook input was not a Vibe pre_tool event");
    return;
  }
  if (typeof input.tool_name !== "string" || input.tool_name === "") {
    cannotCheck(settings, "the hook input had no tool name");
    return;
  }
  if (typeof input.session_id !== "string" || !SESSION_ID.test(input.session_id)) {
    cannotCheck(settings, "the hook input had no usable session ID");
    return;
  }
  const rawInput = input.tool_input ?? null;
  if (rawInput !== null && !isPlainObject(rawInput)) {
    cannotCheck(settings, "the hook input's tool_input was not an object");
    return;
  }

  const call = modelFacingCall(input.tool_name, rawInput);
  const attribution = resolveAttribution(input, env);
  // Only native payload parent_session_id or own session_id may trigger local
  // Offline bypass — never an ambient MODELWARDEN_PARENT_SESSION env var.
  const offlineSession = resolveOfflineSessionId(input);
  const offline = offlineMode(HOOK_CLIENT, offlineSession, env);
  if (offline) {
    if (touchesProtectedSelfState(call.input)) {
      finish(
        {
          decision: "deny",
          reason:
            "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
        },
        undefined,
      );
      return;
    }
    const expiry = new Date(offline.expiresAt * 1000).toISOString();
    const debugNotice =
      String(env?.MODELWARDEN_DEBUG_HOOKS ?? "").trim() === "1"
        ? `ModelWarden: this call is not checked. Offline applies to Vibe session ${offlineSession} until ${expiry}; signed proxy grant.`
        : undefined;
    finish(undefined, debugNotice);
    return;
  }
  const payload = {
    client: HOOK_CLIENT,
    plugin_version: PLUGIN_VERSION,
    client_os: process.platform,
    session_id: attribution.sessionId,
    tool_name: call.name,
    tool_input: call.input,
  };
  if (call.unmapped) payload.tool_unmapped = true;
  if (sendHostIdentityEnabled(env)) {
    const host = firstNonEmpty(os.hostname());
    if (host) payload.host = host;
    const projectDir = firstNonEmpty(input.project_dir, env.VIBE_PROJECT_DIR);
    if (projectDir) payload.project_dir = projectDir;
  }
  const hold = holdSeconds(env);
  if (hold !== undefined) payload.hold_secs = hold;
  if (attribution.agentId !== undefined) payload.agent_id = attribution.agentId;
  const callId = sanitizeLabel(input.tool_call_id, 256);
  if (callId !== undefined) {
    payload.tool_use_id = callId;
  }
  if (typeof input.cwd === "string" && input.cwd !== "") payload.cwd = input.cwd;
  if (sendContextEnabled(env) && typeof input.transcript_path === "string" && input.transcript_path !== "") {
    const context = readVibeTranscriptContext(input.transcript_path, {
      parentSessionId: typeof input.parent_session_id === "string" ? input.parent_session_id : undefined,
      isSubagent: attribution.agentId !== undefined,
    });
    if (context.messages.length > 0) {
      payload.context = context.hasLatestUserRequest
        ? { messages: context.messages, latest_requests: CONTEXT_LATEST_REQUESTS_MARK, records: CONTEXT_RECORDS_MARK }
        : { messages: context.messages, records: CONTEXT_RECORDS_MARK };
      const fitted = fitContextToBody(payload);
      if (fitted.context === undefined) delete payload.context;
      else payload.context = fitted.context;
    }
  }

  let apiKey;
  try {
    apiKey = clientKey(settings);
    validateDestination(settings, { credential: apiKey !== "" });
  } catch (error) {
    cannotCheck(settings, error.message);
    return;
  }
  const dataDir = firstNonEmpty(env.PLUGIN_DATA);
  const kept = readHookBudget(dataDir, attribution.sessionId);
  const deadline = started + preToolWaitMs(kept);
  clearTimeout(belt);
  belt = setTimeout(() => cannotCheck(settings, "no verdict in time"), deadline - Date.now() + BELT_GRACE_MS);
  belt.unref();
  const timeoutMs = deadline - Date.now();
  if (timeoutMs <= 0) {
    cannotCheck(settings, "no time was left within the hook's deadline");
    return;
  }
  const extraHeaders = correlationHeaders(env);
  let response;
  let activeEndpoint = settings;
  try {
    const res = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      buildBody: (remainingMs) => {
        payload.client_deadline_ms = Math.max(1, Math.floor(remainingMs));
        return payload;
      },
      sessionId: attribution.sessionId,
      headers: extraHeaders,
      deadline,
      softRestartRetry: true,
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      env,
    });
    response = res.response;
    activeEndpoint = res.endpoint ?? settings;
  } catch (error) {
    cannotCheck(settings, `ModelWarden at ${displayBaseUrl(activeEndpoint.baseUrl)} is unreachable: ${describeNetworkError(error)}`);
    return;
  }
  if (response.status === 401) {
    const hint = activeEndpoint.keySource?.hint ?? settings.keySource.hint ?? "check MODELWARDEN_CLIENT_API_KEY";
    cannotCheck(settings, `ModelWarden at ${displayBaseUrl(activeEndpoint.baseUrl)} rejected the client key (HTTP 401); ${hint}`);
    return;
  }
  if (response.status !== 200) {
    cannotCheck(settings, `ModelWarden returned HTTP ${response.status}`);
    return;
  }
  let verdict;
  try {
    verdict = JSON.parse(response.body);
  } catch {
    cannotCheck(settings, "ModelWarden returned an unreadable verdict");
    return;
  }
  if (!isPlainObject(verdict)) {
    cannotCheck(settings, "ModelWarden returned an unreadable verdict");
    return;
  }
  // The proxy's time for a call, kept for this session's next check once the
  // answer is written (finish), never before it (best effort; an old proxy
  // sends none and the built-in wait stays), and never in this process: a
  // detached writer keeps it, only when it changed.
  const budget = validHookBudget(verdict.hook_budget_ms);
  const keptRedaction = readOutputRedaction(dataDir, attribution.sessionId);
  // Only update or clear cached output-redaction when the verdict explicitly
  // carries the field; omitted fields (config.try_read() contention or older
  // peer) must preserve the last known policy.
  const hasExplicitRedaction = Object.hasOwn(verdict, "output_redaction");
  const isExplicitRedactionOff = hasExplicitRedaction
    && (verdict.output_redaction === null
      || (isPlainObject(verdict.output_redaction) && verdict.output_redaction.mode === "off"));
  const activeOrigin = canonicalRedactionOrigin(activeEndpoint.baseUrl);
  const parsedRedaction = hasExplicitRedaction ? normalizeOutputRedaction(verdict.output_redaction) : undefined;
  const shouldUpdateRedaction = parsedRedaction !== undefined || isExplicitRedactionOff;
  const nextRedaction = parsedRedaction !== undefined && activeOrigin !== undefined
    ? { ...parsedRedaction, origin: activeOrigin }
    : parsedRedaction;
  const budgetChanged = budget !== undefined && budget !== kept;
  const redactionChanged = shouldUpdateRedaction && !sameOutputRedaction(keptRedaction, nextRedaction);
  if (redactionChanged) {
    // Persist synchronously (atomic write, no directory sweep) before finish()
    // so an immediate back-to-back post_tool never races to a stale policy.
    const redactionFile = outputRedactionFile(dataDir, attribution.sessionId);
    const persisted = redactionFile
      ? writeOutputRedactionFile(
          path.dirname(redactionFile),
          path.basename(redactionFile, ".json"),
          nextRedaction,
          { sweep: false },
        )
      : false;
    if (!persisted && ((nextRedaction ?? keptRedaction)?.fail_policy === "fail_closed")) {
      cannotCheck(settings, "could not persist output-redaction policy");
      return;
    }
  }
  if (budgetChanged) {
    const file = hookBudgetFile(dataDir, attribution.sessionId);
    afterAnswer = () => {
      if (file) keepHookBudgetLater(file, budget);
    };
  }
  const reason = formatStructuredReason(verdict, "ModelWarden safety policy");
  const link = auditLink(verdict.details, activeEndpoint.baseUrl);
  switch (verdict.decision) {
    case "none": {
      const notice = typeof verdict.notice === "string" && verdict.notice.trim() !== "" ? verdict.notice.trim() : undefined;
      // No objection: no stdout output, so Vibe's own permission flow still applies.
      finish(undefined, notice);
      return;
    }
    case "deny":
      finish(deny(`Blocked by ModelWarden: ${reason}${link}`));
      return;
    case "ask":
      // Never fail-open: this is a verdict, not a failure.
      finish(
        deny(
          `ModelWarden asks for confirmation before this tool call (${reason})${link}, ` +
            "and Vibe has no ModelWarden confirmation dialog, so it is blocked.",
        ),
      );
      return;
    default:
      cannotCheck(settings, "ModelWarden returned an unknown decision");
  }
}

// ---------------------------------------------------------------------------
// post_tool
// ---------------------------------------------------------------------------

/** Vibe's tool_status (_foreign_hooks.py:_post_tool_payload) -> MW outcome. */
const OUTCOME_BY_STATUS = Object.freeze({ success: "ran", failure: "failed" });

export function postToolRedactionFailureReason(error) {
  const msg = String(error?.message ?? "");
  if (error?.code === "ETIMEDOUT" || /no answer within|timed out/i.test(msg)) {
    return "local proxy timed out";
  }
  if (/response too large/i.test(msg)) {
    return "proxy response exceeded the size limit";
  }
  return "local proxy could not be reached";
}

async function postTool(env) {
  // Informational only when output redaction is off or fail_open: nothing on
  // stdout/stderr, exit 0. When cached fail_policy is fail_closed, errors emit
  // decision: "deny" and flush stdout before exiting.
  let failClosed = false;
  let hardTimer;
  const clearHardTimer = () => {
    if (hardTimer) {
      clearTimeout(hardTimer);
      hardTimer = undefined;
    }
  };
  const emitAndExit = (reason) => {
    clearHardTimer();
    finish(reason !== undefined ? { decision: "deny", reason } : undefined);
  };
  const onFatal = () => {
    if (failClosed) emitAndExit("ModelWarden output redaction failed closed: internal hook error.");
    else emitAndExit();
  };
  process.stdout.on("error", () => {});
  process.stderr.on("error", () => {});
  process.on("uncaughtException", onFatal);
  process.on("unhandledRejection", onFatal);
  hardTimer = setTimeout(() => {
    if (failClosed) emitAndExit("ModelWarden output redaction failed closed: local proxy timed out.");
    else emitAndExit();
  }, OUTCOME_HTTP_TIMEOUT_MS + 500).unref();
  try {
    const dataDir = firstNonEmpty(env.PLUGIN_DATA);
    const input = JSON.parse(readFileSync(0, "utf8"));
    if (!isPlainObject(input)) return;
    if (typeof input.session_id !== "string" || !SESSION_ID.test(input.session_id)) return;
    const attribution = resolveAttribution(input, env);
    if (offlineMode(HOOK_CLIENT, resolveOfflineSessionId(input), env)) return;
    // R8-29: unreadable/corrupt redaction policy fails closed instead of "redaction off".
    const redactionState = readOutputRedactionState(dataDir, attribution.sessionId);
    if (redactionState.state === "error") {
      failClosed = true;
      emitAndExit("ModelWarden output redaction failed closed: redaction policy could not be read.");
      return;
    }
    const redaction = redactionState.policy;
    failClosed = redaction?.fail_policy === "fail_closed";
    if (redaction && dataDir) {
      const redactionDir = path.join(dataDir, OUTPUT_REDACTION_DIR);
      afterAnswer = () => {
        sweepHookBudgets(redactionDir, Date.now());
      };
    }
    if (input.hook_event_name !== "post_tool") {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: invalid post_tool event.");
      return;
    }
    if (typeof input.tool_name !== "string" || input.tool_name === "") {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: missing tool name.");
      return;
    }
    const outcome = Object.hasOwn(OUTCOME_BY_STATUS, input.tool_status) ? OUTCOME_BY_STATUS[input.tool_status] : undefined;
    if (!outcome) {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: unknown tool status.");
      return;
    }
    const settings = resolveSettings(env);
    const body = {
      client: HOOK_CLIENT,
      session_id: attribution.sessionId,
      tool_name: modelFacingCall(input.tool_name, null).name,
      outcome,
    };
    if (attribution.agentId !== undefined) body.agent_id = attribution.agentId;
    const callId = sanitizeLabel(input.tool_call_id, 256);
    if (callId !== undefined) {
      body.tool_use_id = callId;
    }
    let scanText;
    if (redaction) {
      if (outcome === "ran") {
        if (typeof input.tool_output_text === "string") scanText = input.tool_output_text;
      } else if (outcome === "failed") {
        const hasOut = typeof input.tool_output_text === "string" && input.tool_output_text !== "";
        const hasErr = typeof input.tool_error === "string" && input.tool_error !== "";
        if (hasOut && hasErr) scanText = `${input.tool_output_text}\n${input.tool_error}`;
        else if (hasErr) scanText = input.tool_error;
        else if (typeof input.tool_output_text === "string") scanText = input.tool_output_text;
        else if (typeof input.tool_error === "string") scanText = input.tool_error;
      }
    }

    if (!redaction || scanText === undefined) {
      await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
        body,
        sessionId: attribution.sessionId,
        timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
        headers: correlationHeaders(env),
        filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
        env,
      });
      return;
    }

    if (Buffer.byteLength(scanText, "utf8") > OUTPUT_REDACTION_MAX_BYTES) {
      if (failClosed) {
        emitAndExit("ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy.");
        return;
      }
      await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
        body,
        sessionId: attribution.sessionId,
        timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
        headers: correlationHeaders(env),
        filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
        env,
      });
      return;
    }

    clearHardTimer();
    hardTimer = setTimeout(() => {
      if (failClosed) emitAndExit("ModelWarden post-tool output redaction failed closed (tool already executed): local proxy timed out.");
      else emitAndExit();
    }, OUTPUT_REDACTION_TIMEOUT_MS + 1000).unref();

    const boundOrigin = redaction?.origin;
    let res;
    try {
      res = await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
        body: { ...body, tool_result: scanText },
        sessionId: attribution.sessionId,
        timeoutMs: OUTPUT_REDACTION_TIMEOUT_MS,
        maxResponseBytes: MAX_OUTCOME_RESPONSE_BYTES,
        headers: correlationHeaders(env),
        filterEndpoint: (ep) => trustedForAllow(ep.baseUrl)
          && (!boundOrigin || canonicalRedactionOrigin(ep.baseUrl) === boundOrigin),
        env,
      });
    } catch (error) {
      if (failClosed) {
        const reason = postToolRedactionFailureReason(error);
        emitAndExit(`ModelWarden post-tool output redaction failed closed (tool already executed): ${reason}.`);
      }
      return;
    }
    if (!trustedForAllow(res?.endpoint?.baseUrl ?? settings.baseUrl)) {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: endpoint refused by transport trust policy.");
      return;
    }
    const response = res?.response;
    if (!response || response.status !== 200) {
      if (failClosed) emitAndExit(`ModelWarden output redaction failed closed: proxy returned HTTP ${response?.status ?? "error"}.`);
      return;
    }
    let answer;
    try {
      answer = JSON.parse(response.body);
    } catch {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: unreadable proxy response.");
      return;
    }
    if (!isPlainObject(answer)) {
      if (failClosed) emitAndExit("ModelWarden output redaction failed closed: unreadable proxy response.");
      return;
    }
    if (answer.extension_action === "redact") {
      const validRedacted = typeof answer.redacted_content === "string"
        && Buffer.byteLength(answer.redacted_content, "utf8") <= MAX_OUTCOME_RESPONSE_BYTES;
      if (validRedacted) {
        // Vibe 3.0.4 replaces tool_output_text with raw reason on decision: deny (no self-prefix).
        emitAndExit(answer.redacted_content);
      } else if (failClosed) {
        emitAndExit("ModelWarden output redaction failed closed: invalid redacted proxy response.");
      }
    } else if (answer.extension_action === "block") {
      if (answer.redacted_content !== undefined) {
        if (failClosed) emitAndExit("ModelWarden output redaction failed closed: contradictory proxy response.");
        return;
      }
      emitAndExit(
        typeof answer.extension_block_reason === "string" && answer.extension_block_reason !== ""
          ? answer.extension_block_reason
          : "ModelWarden blocked this tool output because it contained sensitive credentials.",
      );
    } else if (
      answer.extension_action === "allow"
      || answer.extension_action === "none"
      || (answer.extension_action === undefined && answer.recorded === true)
    ) {
      // Explicit clean response.
      return;
    } else if (failClosed) {
      // R7-23: semantically invalid HTTP 200 fails closed.
      emitAndExit("ModelWarden output redaction failed closed: invalid proxy response action.");
    }
  } catch {
    if (failClosed) {
      emitAndExit("ModelWarden output redaction failed closed: internal hook error.");
      return;
    }
    // Swallowed on purpose when redaction is off or fail_open (invariant 6).
  } finally {
    if (!finished) emitAndExit();
  }
}

// ---------------------------------------------------------------------------
// post_agent / stop (fail-open Completion Guard & file-lease release)
// ---------------------------------------------------------------------------

function latestMessageByRole(messages, role) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const m = messages[i];
    if (m?.role === role && typeof m.content === "string" && m.content.trim() !== "") {
      return m.content.trim();
    }
  }
  return "";
}

async function postAgent(env) {
  // Default fail-open for compatibility with Vibe's strict=false post_agent
  // registration. When MODELWARDEN_STOP_STRICT is enabled, errors emit
  // decision: "deny" so Completion Guard fails closed on protection failures.
  const strictStop = TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_STOP_STRICT).toLowerCase());
  let hardTimer;
  const clearHardTimer = () => {
    if (hardTimer) {
      clearTimeout(hardTimer);
      hardTimer = undefined;
    }
  };
  const endPostAgent = (output) => {
    clearHardTimer();
    finish(output);
  };
  const stopFail = (reason) => {
    if (finished) return;
    if (strictStop) endPostAgent(deny(`ModelWarden Completion Guard failed closed: ${reason}`));
    else endPostAgent(undefined);
  };
  const quiet = () => stopFail("hook timed out or crashed");
  process.on("uncaughtException", quiet);
  process.on("unhandledRejection", quiet);
  // A closed pipe must not turn into a crash (non-zero exit).
  process.stdout.on("error", () => {});
  const timeoutMs = resolveStopTimeoutMs(env);
  hardTimer = setTimeout(quiet, Math.min(POST_AGENT_HOOK_TIMEOUT_MS, timeoutMs + POST_AGENT_FLUSH_MARGIN_MS));
  hardTimer.unref();
  try {
    const input = JSON.parse(readFileSync(0, "utf8"));
    if (!isPlainObject(input)) {
      stopFail("invalid post_agent input");
      return;
    }
    if (
      typeof input.hook_event_name === "string" &&
      input.hook_event_name !== "" &&
      input.hook_event_name !== "post_agent" &&
      input.hook_event_name !== "stop" &&
      input.hook_event_name !== "Stop"
    ) {
      stopFail("unexpected hook event name");
      return;
    }
    // Hard anti-loop guard: never bounce twice on harness re-entry.
    if (input.stop_hook_active === true || input.stopHookActive === true) return;
    if (typeof input.session_id !== "string" || !SESSION_ID.test(input.session_id)) {
      stopFail("missing or invalid session ID");
      return;
    }
    const attribution = resolveAttribution(input, env);
    if (offlineMode(HOOK_CLIENT, resolveOfflineSessionId(input), env)) return;

    const explicitAgentId = sanitizeLabel(firstNonEmpty(input.agent_id, input.agentId), 128);
    const agentId = explicitAgentId ?? attribution.agentId;

    let finalResponse = firstNonEmpty(
      input.last_assistant_message,
      input.final_response,
      input.assistant_response,
      input.message,
    );
    let userPrompt = firstNonEmpty(input.user_prompt, input.userPrompt);
    if (
      (!finalResponse || !userPrompt) &&
      sendContextEnabled(env) &&
      typeof input.transcript_path === "string" &&
      input.transcript_path !== ""
    ) {
      const ctx = readVibeTranscriptContext(input.transcript_path, {
        parentSessionId: typeof input.parent_session_id === "string" ? input.parent_session_id : undefined,
        isSubagent: agentId !== undefined,
      });
      if (!finalResponse) finalResponse = latestMessageByRole(ctx.messages, "assistant");
      if (!userPrompt) userPrompt = latestMessageByRole(ctx.messages, "user");
    }

    const headers = correlationHeaders(env);
    const terminalKey = firstNonEmpty(input.terminal_key, input.terminalKey, headers["X-ModelWarden-Terminal-Id"]);
    const body = {
      client: HOOK_CLIENT,
      session_id: attribution.sessionId,
      final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
    };
    if (userPrompt) body.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
    if (agentId !== undefined) body.agent_id = agentId;
    if (terminalKey) body.terminal_key = terminalKey;

    const settings = resolveSettings(env);
    const { response, endpoint } = await requestWithFailover(settings, "POST", "/v1/hooks/stop", {
      body,
      sessionId: attribution.sessionId,
      timeoutMs,
      headers,
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      env,
    });
    if (!trustedForAllow(endpoint?.baseUrl ?? settings.baseUrl)) {
      stopFail("endpoint refused by transport trust policy");
      return;
    }
    if (response.status !== 200) {
      stopFail(`proxy returned HTTP ${response.status}`);
      return;
    }
    let answer;
    try {
      answer = JSON.parse(response.body);
    } catch {
      stopFail("proxy returned unreadable JSON");
      return;
    }
    if (!isPlainObject(answer)) {
      stopFail("proxy returned invalid response shape");
      return;
    }
    if (
      answer.action === "bounce" &&
      typeof answer.challenge === "string" &&
      answer.challenge.trim() !== ""
    ) {
      // Vibe's post_agent wire protocol (_foreign_hooks.py:_interpret_post_agent_stdout):
      // `{"decision":"deny","reason":...}` requests a single turn revision; empty stdout accepts.
      // Clear the hard timer and flush stdout via finish(...) before exiting so pipes never truncate.
      endPostAgent({ decision: "deny", reason: answer.challenge.trim() });
      return;
    }
  } catch {
    stopFail("proxy unreachable or internal error");
  } finally {
    if (!finished) endPostAgent(undefined);
  }
}

// ---------------------------------------------------------------------------
// Entry
// ---------------------------------------------------------------------------

export async function run(mode, env = process.env) {
  if (mode === "pre_tool") {
    await preTool(env);
    return;
  }
  if (mode === "post_tool") {
    await postTool(env);
    return;
  }
  if (mode === "post_agent" || mode === "stop") {
    await postAgent(env);
    return;
  }
  // A broken hooks.toml, not a verdict: Vibe's failure path (strict denies).
  finish(undefined, `unknown hook mode ${JSON.stringify(String(mode))}; expected pre_tool, post_tool or post_agent`, 2);
}

/** Whether Node runs this file as its entry module (not imported by a test). */
function isEntryModule() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    // When in doubt, run: skipping the check would let every call through.
    return true;
  }
}

if (isEntryModule()) {
  run(process.argv[2]).catch((error) => {
    if (process.argv[2] === "pre_tool") {
      cannotCheck(resolveSettingsSafe(), `unexpected error: ${error?.message ?? error}`);
    } else {
      process.exit(0);
    }
  });
}

function resolveSettingsSafe() {
  try {
    return resolveSettings(process.env);
  } catch {
    return { failOpen: TRUE_VALUES.has(firstNonEmpty(process.env.MODELWARDEN_FAIL_OPEN).toLowerCase()), notes: [] };
  }
}
