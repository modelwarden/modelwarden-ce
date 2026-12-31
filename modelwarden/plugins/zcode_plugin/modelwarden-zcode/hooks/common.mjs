// ModelWarden ZCode plugin: shared helpers of the hooks-mode scripts
// (pre-tool-use.mjs, user-prompt-submit.mjs, permission-request.mjs).
//
// Contract (tests: plugins/zcode_plugin/tests/):
// - stdout is empty or exactly one JSON object; diagnostics go to stderr.
// - Never answers "allow" to a PreToolUse: a call ModelWarden does not object
//   to gets no output, so ZCode's own permission rules still apply.
// - The proxy address and client key come from the environment, ZCode's own
//   `modelwarden` provider entry (the same entry sync-models.mjs keeps), or the
//   running proxy's discovery file. This module only reads ZCode's config,
//   never writes it.
// - The client key goes only to the address it was configured for, as a
//   Bearer header; it is never printed or logged.

import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The plugin's version, mirrored by the three manifests. */
export const PLUGIN_VERSION = "0.2.6";
/** The hook gateway's client label for ZCode. */
export const CLIENT = "zcode";
export const DEFAULT_BASE_URL = "http://127.0.0.1:3758";
const PROVIDER_NAME = "modelwarden";

/**
 * ZCode's PreToolUse `timeoutMs` in hooks.json. ZCode 3.14.3 honours 3600 s (a
 * hook answering at 3,500 s was neither killed nor ignored; plan
 * hook-deadline-follows-timeout-020, step 0). On a timeout ZCode lets the call
 * run, so the plugin's wait stays AGENT_HOOK_MARGIN_MS inside it and its own
 * fail policy always answers first.
 */
export const AGENT_HOOK_TIMEOUT_MS = 3_600_000;
export const AGENT_HOOK_MARGIN_MS = 10_000;
/** The proxy's time for one call (T) before it has said one: 240 s (contract v1.1). */
export const DEFAULT_HOOK_BUDGET_MS = 240_000;
/**
 * The built-in wait for one tool-call verdict at T = 240 s, counted from the
 * start of the hook.
 */
export const PRE_TOOL_USE_HTTP_TIMEOUT_MS = 280_000;

/** A `hook_budget_ms` worth keeping: a positive integer, else undefined. */
export function validHookBudget(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

/**
 * The PreToolUse wait for the proxy's T: the built-in wait moved by however
 * much T exceeds 240 s, never below it and never past ZCode's timeout less the
 * margin.
 */
export function preToolUseWaitMs(budgetMs) {
  const budget = validHookBudget(budgetMs) ?? DEFAULT_HOOK_BUDGET_MS;
  return Math.min(AGENT_HOOK_TIMEOUT_MS - AGENT_HOOK_MARGIN_MS,
    Math.max(PRE_TOOL_USE_HTTP_TIMEOUT_MS, PRE_TOOL_USE_HTTP_TIMEOUT_MS + budget - DEFAULT_HOOK_BUDGET_MS));
}
/**
 * Time a PermissionRequest hold may take, sent as `remaining_ms`. The proxy
 * caps its hold at 540 s and ends it 5 s before this, so its own expiry
 * answer always arrives first.
 */
export const HOLD_REMAINING_MS = 545_000;
/** The hold's HTTP wait ends this long after `remaining_ms`. Together they
 *  stay below the PermissionRequest `timeoutMs` in hooks.json (600000). */
export const HOLD_HTTP_GRACE_MS = 10_000;

/*
 * The session's user prompts are the judge context, newest last. The plugin
 * keeps no prompt count, per-prompt cut or total of its own (owner 2026-11-24,
 * plan hook-deadline-follows-timeout-020): every stored prompt goes whole, and
 * the proxy's judge budget decides what the Judge reads (owner #20231). Only
 * the two byte limits below remain: the store's file and the hook request.
 */
/**
 * Largest prompt file, and the most read back; the oldest prompts other than
 * the user's newest words go first to stay below it. When the newest words
 * alone do not fit, they are cut with CUT_TO_FIT_NOTE: they could not fit the
 * hook request either.
 */
export const PROMPT_FILE_MAX_BYTES = 8 * 1024 * 1024;
/** The proxy refuses a hook body over 10 MiB; only the context shrinks to fit. */
export const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
export const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
/** Prompt files of sessions idle this long are removed. */
export const PROMPT_FILE_TTL_MS = 7 * 24 * 3_600_000;
/** Most prompt files kept; the least recently used go first. */
export const PROMPT_FILE_LIMIT = 200;
/** The context marks its newest message as the user's latest request. */
export const CONTEXT_LATEST_REQUESTS_MARK = "1";

/**
 * ZCode tools that only act on ZCode itself (its to-do list, its question to
 * you, its own session and goal notes). They are never sent for a check, so an
 * unreachable proxy never blocks them. Exact names only; everything else,
 * including the node REPL (`js`), subagents (`Agent`/`Task`) and skills, is
 * checked.
 */
export const HARNESS_ONLY_TOOLS = new Set([
  "AskUserQuestion",
  "GoalRead",
  "ReadSessionContext",
  "TodoRead",
  "TodoWrite",
]);

const TRUE_VALUES = new Set(["1", "true", "yes", "on"]);
const FALSE_VALUES = new Set(["0", "false", "no", "off"]);
const MAX_SMALL_FILE_BYTES = 64 * 1024;
const MAX_ZCODE_CONFIG_BYTES = 8 * 1024 * 1024;
export const DEFAULT_CONNECT_TIMEOUT_MS = 1_000;
export const DEFAULT_FAILOVER_COOLDOWN_MS = 15_000;
export const ENDPOINT_HEALTH_FILE = "endpoint-health.json";
const ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024;
const CA_CERT_MAX_BYTES = 256 * 1024;
/** The gateway's identifier rule for `tool_use_id`. */
const CALL_ID = /^[A-Za-z0-9._-]{1,256}$/;
const GATEWAY_LABEL = /^[A-Za-z0-9._-]+$/;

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

export function firstNonEmpty(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return "";
}

export function isHarnessOnlyTool(name) {
  return typeof name === "string" && HARNESS_ONLY_TOOLS.has(name);
}

/** A ZCode stdin field, read in either of the two spellings ZCode sends. */
export function field(input, snake, camel) {
  if (!input || typeof input !== "object") return undefined;
  return input[snake] !== undefined ? input[snake] : input[camel];
}

/** A non-empty string field, else undefined. */
export function textField(input, snake, camel) {
  const value = field(input, snake, camel);
  return typeof value === "string" && value !== "" ? value : undefined;
}

/** ZCode's session id: the hook input's, else the hook environment's. */
export function sessionIdOf(input, env = process.env) {
  return textField(input, "session_id", "sessionId") ?? (firstNonEmpty(env.ZCODE_SESSION_ID) || undefined);
}

/** The call's id normalized to satisfy the gateway's `is_label` rule so
 *  provider IDs with `:` or `/` never fail with HTTP 400 and still hit dedupe. */
export function callIdOf(input) {
  const id = textField(input, "tool_use_id", "toolCallId");
  return id !== undefined ? sanitizeLabel(id, 256) : undefined;
}

/**
 * Whether a Write/Edit target is a Markdown file inside ZCode's own storage
 * root, where ZCode 3.14.3 keeps its memory notes and lets Markdown writes run
 * without its approval card in build and plan mode. Resolved as ZCode resolves
 * a tool path (an absolute path normalized, a relative one against the hook's
 * `cwd`, no `~` expansion); the root is ZCODE_STORAGE_DIR (trimmed) or
 * `~/.zcode`, as in ZCode. Deliberately wider than ZCode's per-project memory
 * folder (anywhere under the root); case-insensitive on Windows.
 */
export function inZCodeStorageMarkdown(filePath, cwd, { env = process.env, home = os.homedir(), platform = process.platform } = {}) {
  if (typeof filePath !== "string" || filePath === "") return false;
  const p = platform === "win32" ? path.win32 : path.posix;
  const fold = (value) => (platform === "win32" ? value.toLowerCase() : value);
  const base = firstNonEmpty(cwd, env.ZCODE_PROJECT_DIR) || process.cwd();
  const target = fold(p.isAbsolute(filePath) ? p.normalize(filePath) : p.resolve(base, filePath));
  if (!target.endsWith(".md")) return false;
  const root = fold(p.resolve(firstNonEmpty(env.ZCODE_STORAGE_DIR) || p.join(home, ".zcode")));
  const relative = p.relative(root, target);
  return (
    relative !== "" &&
    relative !== ".." &&
    !relative.startsWith(`..${p.sep}`) &&
    !relative.startsWith("../") &&
    !p.isAbsolute(relative)
  );
}

/** Normalize a proxy address to its origin-relative base (no `/v1`). */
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

function hostPort(value) {
  try {
    const url = new URL(value);
    return `${url.hostname}:${url.port || (url.protocol === "https:" ? "443" : "80")}`;
  } catch {
    return "";
  }
}

/**
 * Read a small file that must belong to the current user. On POSIX systems a
 * file that another user owns or can write is refused, because it could send
 * this plugin (and its key) to a different server. `privateOnly` also refuses
 * files that others can read; `groupWritable` accepts a group-writable file
 * (still never a world-writable one). Returns the text, or throws with a
 * short reason.
 */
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
  const hasCred = Boolean(credential || settings?.key || urlCredential);
  const source = settings?.addressSource ?? "default";
  if (source === "explicit") {
    // R7-17 / R8-34: enforce comparable checks (reject userinfo, query, fragment, unsafe paths).
    if (!dest.comparable) throw new Error("invalid proxy destination");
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

export function readOwnedFile(
  file,
  { privateOnly = false, maxBytes = MAX_SMALL_FILE_BYTES, platform = process.platform } = {},
) {
  // O_NOFOLLOW | O_NONBLOCK on POSIX: symlinks fail immediately and a FIFO
  // opens without blocking and fails the regular-file check below.
  const openFlags = fs.constants.O_RDONLY
    | (platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0) : 0);
  const fd = fs.openSync(file, openFlags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("not a regular file");
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) throw new Error("owned by another user");
      const forbidden = privateOnly ? 0o077 : 0o022;
      if ((stat.mode & forbidden) !== 0) {
        throw new Error(privateOnly ? "readable by other users" : "writable by other users");
      }
    }
    if (stat.size > maxBytes) throw new Error("too large");
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    return buffer.subarray(0, length).toString("utf8");
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * ZCode's `modelwarden` provider entry in `~/.zcode/v2/config.json`, found the
 * way sync-models.mjs finds it: by name, or by the default proxy address.
 * Returns {baseUrl, key} (either may be missing), or {note} when the entry
 * cannot be used. Read only. Refuses group-writable or world-writable files
 * (0o022) and symlinks (O_NOFOLLOW) so another user cannot redirect requests
 * or steal credentials.
 */
function normalizePriority(value, fallback = 1) {
  const num = Number(value);
  return Number.isSafeInteger(num) && num >= 1 ? num : fallback;
}

export function fnv1a32(text) {
  const bytes = Buffer.from(typeof text === "string" ? text : "", "utf8");
  let hash = 0x811c9dc5;
  for (let i = 0; i < bytes.length; i += 1) {
    hash ^= bytes[i];
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

export function endpointHealthFilePath(env = process.env, platform = process.platform) {
  const dir = sessionModeDir(env, platform);
  if (!dir) return "";
  return platform === "win32"
    ? path.win32.join(dir, ENDPOINT_HEALTH_FILE)
    : path.posix.join(dir, ENDPOINT_HEALTH_FILE);
}

export function readEndpointHealth(env = process.env, { platform = process.platform } = {}) {
  const empty = { version: 1, unhealthy: {} };
  const file = endpointHealthFilePath(env, platform);
  if (!file) return empty;
  let fd;
  try {
    const openFlags =
      fs.constants.O_RDONLY |
      (platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0) : 0);
    fd = fs.openSync(file, openFlags);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) return empty;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) return empty;
      if ((stat.mode & 0o077) !== 0) return empty;
    }
    if (stat.size > ENDPOINT_HEALTH_MAX_BYTES) return empty;
    const buffer = Buffer.alloc(ENDPOINT_HEALTH_MAX_BYTES + 1);
    const length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    if (length > ENDPOINT_HEALTH_MAX_BYTES) return empty;
    const doc = JSON.parse(buffer.subarray(0, length).toString("utf8"));
    if (!isPlainObject(doc) || doc.version !== 1 || !isPlainObject(doc.unhealthy)) return empty;
    const unhealthy = {};
    for (const [key, entry] of Object.entries(doc.unhealthy)) {
      if (
        typeof key === "string" &&
        key !== "" &&
        isPlainObject(entry) &&
        Number.isSafeInteger(entry.unhealthy_until_ms) &&
        entry.unhealthy_until_ms > 0
      ) {
        unhealthy[key] = { unhealthy_until_ms: entry.unhealthy_until_ms };
      }
    }
    return { version: 1, unhealthy };
  } catch {
    return empty;
  } finally {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function writeEndpointHealth(state, env = process.env, { platform = process.platform, nowMs } = {}) {
  const file = endpointHealthFilePath(env, platform);
  if (!file) return false;
  const dir = platform === "win32" ? path.win32.dirname(file) : path.posix.dirname(file);
  let temporary = "";
  let fd;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dirStat = fs.lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (dirStat.uid !== process.getuid() || (dirStat.mode & 0o022) !== 0) return false;
    }
    try {
      const targetStat = fs.lstatSync(file);
      if (targetStat.isSymbolicLink() || !targetStat.isFile()) return false;
      if (platform !== "win32" && typeof process.getuid === "function" && targetStat.uid !== process.getuid()) {
        return false;
      }
    } catch (error) {
      if (error?.code !== "ENOENT") return false;
    }
    const rawUnhealthy = isPlainObject(state?.unhealthy) ? state.unhealthy : {};
    const unhealthy = {};
    for (const [key, entry] of Object.entries(rawUnhealthy)) {
      if (
        typeof key === "string" &&
        key !== "" &&
        isPlainObject(entry) &&
        Number.isSafeInteger(entry.unhealthy_until_ms) &&
        entry.unhealthy_until_ms > 0 &&
        (nowMs === undefined || entry.unhealthy_until_ms > nowMs)
      ) {
        unhealthy[key] = { unhealthy_until_ms: entry.unhealthy_until_ms };
      }
    }
    const serialized = JSON.stringify({ version: 1, unhealthy });
    if (Buffer.byteLength(serialized, "utf8") > ENDPOINT_HEALTH_MAX_BYTES) return false;
    const join = platform === "win32" ? path.win32.join : path.posix.join;
    temporary = join(
      dir,
      `.${ENDPOINT_HEALTH_FILE}.${process.pid}.${Date.now()}.${Math.random().toString(16).slice(2, 10)}.tmp`,
    );
    const flags =
      fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | (platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) : 0);
    fd = fs.openSync(temporary, flags, 0o600);
    if (platform !== "win32" && typeof fs.fchmodSync === "function") {
      try { fs.fchmodSync(fd, 0o600); } catch { /* ignore */ }
    }
    fs.writeSync(fd, serialized, 0, "utf8");
    fs.closeSync(fd);
    fd = undefined;
    fs.renameSync(temporary, file);
    temporary = "";
    return true;
  } catch {
    if (fd !== undefined) {
      try { fs.closeSync(fd); } catch { /* ignore */ }
    }
    if (temporary) {
      try { fs.rmSync(temporary, { force: true }); } catch { /* ignore */ }
    }
    return false;
  }
}

export function markEndpointUnhealthy(
  baseUrl,
  { env = process.env, platform = process.platform, nowMs = Date.now(), cooldownMs = DEFAULT_FAILOVER_COOLDOWN_MS } = {},
) {
  const key = normalizeBaseUrl(baseUrl);
  const health = readEndpointHealth(env, { platform });
  health.unhealthy[key] = { unhealthy_until_ms: Math.floor(nowMs + Math.max(1, cooldownMs)) };
  return writeEndpointHealth(health, env, { platform, nowMs });
}

export function clearEndpointUnhealthy(
  baseUrl,
  { env = process.env, platform = process.platform, nowMs = Date.now() } = {},
) {
  const key = normalizeBaseUrl(baseUrl);
  const health = readEndpointHealth(env, { platform });
  if (!Object.prototype.hasOwnProperty.call(health.unhealthy, key)) return false;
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
    fs.constants.O_RDONLY |
    (platform !== "win32" ? (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0) : 0);
  const fd = fs.openSync(trimmed, openFlags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("CA certificate is not a regular file");
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() && stat.uid !== 0) {
        throw new Error("CA certificate is owned by another user");
      }
      if ((stat.mode & 0o022) !== 0) throw new Error("CA certificate is writable by other users");
    }
    if (stat.size > CA_CERT_MAX_BYTES) throw new Error("CA certificate is too large");
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    const pem = buffer.subarray(0, length).toString("utf8").trim();
    if (!pem) throw new Error("CA certificate file is empty");
    return pem;
  } finally {
    fs.closeSync(fd);
  }
}

function keyFromClientKeyObject(clientKey, platform, notes) {
  if (!isPlainObject(clientKey)) return undefined;
  if (clientKey.kind === "inline" && firstNonEmpty(clientKey.value)) {
    return firstNonEmpty(clientKey.value);
  }
  if (clientKey.kind === "file" && typeof clientKey.path === "string" && clientKey.path !== "") {
    try {
      const value = firstNonEmpty(readOwnedFile(clientKey.path, { privateOnly: true, platform }).split(/\r?\n/)[0]);
      if (value) return value;
    } catch (error) {
      if (notes) notes.push(`the proxy's client key file could not be read (${error?.code ?? error?.message ?? error})`);
    }
  }
  return undefined;
}

function keyFromEntry(entry, platform, notes) {
  if (!isPlainObject(entry)) return undefined;
  const inline = firstNonEmpty(entry.apiKey, entry.api_key);
  if (inline) return inline;
  const keyFile = firstNonEmpty(entry.apiKeyFile, entry.api_key_file);
  if (keyFile) {
    try {
      const value = firstNonEmpty(readOwnedFile(keyFile, { privateOnly: true, platform }).split(/\r?\n/)[0]);
      if (value) return value;
    } catch (error) {
      if (notes) notes.push(`endpoint key file could not be read (${error?.code ?? error?.message ?? error})`);
    }
  }
  return keyFromClientKeyObject(entry.client_key ?? entry.clientKey, platform, notes);
}

function parseEndpointsArray(list, { sticky = false, platform = process.platform, requireComparable = false, notes } = {}) {
  if (!Array.isArray(list) || list.length === 0) return [];
  const seen = new Set();
  const out = [];
  for (const item of list) {
    if (!isPlainObject(item)) continue;
    const raw = firstNonEmpty(item.baseUrl, item.base_url);
    if (!raw || !isHttpUrl(raw)) continue;
    if (requireComparable && !inspectDestination(raw).comparable) continue;
    const baseUrl = normalizeBaseUrl(raw);
    if (seen.has(baseUrl)) continue;
    seen.add(baseUrl);
    const defaultPriority = sticky ? 1 : out.length + 1;
    const priority = normalizePriority(item.priority, defaultPriority);
    const caCert = firstNonEmpty(item.caCert, item.ca_cert, item.ca_cert_path, item.caCertPath) || undefined;
    const key = keyFromEntry(item, platform, notes);
    out.push({ baseUrl, rawBaseUrl: raw, priority, caCert, key });
  }
  return out;
}

function readPluginSettings(env, { platform = process.platform } = {}) {
  const explicit = firstNonEmpty(env?.MODELWARDEN_SETTINGS_FILE);
  const candidates = [];
  if (explicit) {
    candidates.push(explicit);
  } else {
    const modeDir = sessionModeDir(env, platform);
    if (modeDir) {
      const join = platform === "win32" ? path.win32.join : path.posix.join;
      candidates.push(join(modeDir, "settings.json"));
    }
  }
  for (const file of candidates) {
    try {
      const doc = JSON.parse(readOwnedFile(file, { platform }));
      if (isPlainObject(doc)) return { file, document: doc };
      return { note: `settings file ${file} ignored: not a JSON object` };
    } catch (error) {
      if (error?.code === "ENOENT") continue;
      return { note: `settings file ${file} ignored: ${error?.message ?? error}` };
    }
  }
  return {};
}

export function readProviderEntry(home, { platform = process.platform } = {}) {
  if (!home) return {};
  const file = path.join(home, ".zcode", "v2", "config.json");
  let document;
  try {
    document = JSON.parse(readOwnedFile(file, { maxBytes: MAX_ZCODE_CONFIG_BYTES, platform }));
  } catch (error) {
    if (error?.code === "ENOENT") return {};
    return { note: `ZCode config ${file} ignored: ${error?.message ?? error}` };
  }
  const providers = document?.provider;
  if (!providers || typeof providers !== "object") return {};
  const defaultHostPort = hostPort(DEFAULT_BASE_URL);
  const matches = Object.values(providers).filter((entry) => {
    if (!entry || typeof entry !== "object") return false;
    if (entry.name === PROVIDER_NAME) return true;
    const baseURL = entry.options?.baseURL;
    return typeof baseURL === "string" && hostPort(baseURL) === defaultHostPort;
  });
  if (matches.length !== 1) {
    return matches.length > 1 ? { note: `ZCode config ${file} has ${matches.length} ModelWarden providers; none is used` } : {};
  }
  const options = matches[0].options && typeof matches[0].options === "object" ? matches[0].options : {};
  const result = { options };
  if (typeof options.baseURL === "string" && isHttpUrl(options.baseURL)) result.baseUrl = normalizeBaseUrl(options.baseURL);
  const key = firstNonEmpty(options.apiKey);
  if (key) result.key = key;
  const caCert = firstNonEmpty(options.caCert, options.ca_cert, options.ca_cert_path, options.caCertPath);
  if (caCert) result.caCert = caCert;
  if (Array.isArray(options.endpoints) && options.endpoints.length > 0) {
    result.endpoints = options.endpoints;
  }
  return result;
}

/**
 * Where the local ModelWarden proxy publishes its discovery file by default:
 * `client.json` in the platform config directory (beside config.json).
 * MODELWARDEN_DISCOVERY_FILE overrides it.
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

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === "EPERM";
  }
}

/**
 * The proxy's discovery file: {baseUrl, key?} for a valid file whose proxy
 * process is running, otherwise {note} explaining why it was ignored (a
 * missing file is not noteworthy and returns {}).
 */
export function readDiscovery(env, { platform = process.platform, isAlive = processIsAlive } = {}) {
  const file = discoveryFilePath(env, platform);
  if (!file) return {};
  let document;
  try {
    document = JSON.parse(readOwnedFile(file, { platform }));
  } catch (error) {
    if (error?.code === "ENOENT") return {};
    return { note: `discovery file ${file} ignored: ${error?.message ?? error}` };
  }
  if (!document || typeof document !== "object" || document.version !== 1) {
    return { note: `discovery file ${file} ignored: unsupported version` };
  }
  const notes = [];
  const topCaCert = firstNonEmpty(document.ca_cert_path, document.caCert) || undefined;
  const topKey = keyFromClientKeyObject(document.client_key, platform, notes);
  const parsedEndpoints = parseEndpointsArray(document.endpoints, {
    platform,
    requireComparable: true,
    notes,
  });
  if (parsedEndpoints.length > 0) {
    if (document.pid !== undefined) {
      if (!Number.isSafeInteger(document.pid) || document.pid <= 0) {
        return { note: `discovery file ${file} ignored: no usable pid` };
      }
      if (parsedEndpoints.length === 1 && !isAlive(document.pid)) {
        return { note: `discovery file ${file} ignored: its proxy is not running` };
      }
    } else if (parsedEndpoints.length === 1) {
      return { note: `discovery file ${file} ignored: no usable pid` };
    }
    const endpoints = parsedEndpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      caCert: ep.caCert ?? topCaCert,
      key: ep.key ?? topKey,
    }));
    const result = { baseUrl: endpoints[0].baseUrl, caCert: endpoints[0].caCert, endpoints };
    if (endpoints[0].key) result.key = endpoints[0].key;
    if (notes.length > 0) result.note = notes[0];
    return result;
  }
  if (typeof document.base_url !== "string" || !isHttpUrl(document.base_url)) {
    return { note: `discovery file ${file} ignored: no usable base_url` };
  }
  if (!Number.isSafeInteger(document.pid) || document.pid <= 0 || !isAlive(document.pid)) {
    return { note: `discovery file ${file} ignored: its proxy is not running` };
  }
  const result = { baseUrl: normalizeBaseUrl(document.base_url), caCert: topCaCert };
  if (topKey) result.key = topKey;
  if (notes.length > 0) result.note = notes[0];
  return result;
}

export function resolveSettings(env = process.env, { home = os.homedir(), platform = process.platform, isAlive } = {}) {
  const notes = [];
  const pluginSettings = readPluginSettings(env, { platform });
  if (pluginSettings.note) notes.push(pluginSettings.note);
  const settingsDoc = pluginSettings.document;
  const provider = readProviderEntry(home, { platform });
  if (provider.note) notes.push(provider.note);
  const discovery = readDiscovery(env, { platform, isAlive });
  if (discovery.note) notes.push(discovery.note);

  const envLoadBalance = firstNonEmpty(env.MODELWARDEN_LOAD_BALANCE).toLowerCase();
  const settingsLoadBalance = firstNonEmpty(
    settingsDoc?.loadBalance,
    settingsDoc?.load_balance,
    provider.options?.loadBalance,
    provider.options?.load_balance,
  ).toLowerCase();
  const stickyEnv = envLoadBalance === "sticky";
  const stickySettings = (envLoadBalance || settingsLoadBalance) === "sticky";

  const globalCaCert =
    firstNonEmpty(
      env.MODELWARDEN_CA_CERT,
      env.MODELWARDEN_CA_CERT_PATH,
      settingsDoc?.caCert,
      settingsDoc?.ca_cert,
      settingsDoc?.ca_cert_path,
      settingsDoc?.caCertPath,
      provider.caCert,
    ) || undefined;
  const envKey = firstNonEmpty(env.MODELWARDEN_CLIENT_API_KEY, env.MODELWARDEN_API_KEY);
  const settingsGlobalKey = keyFromEntry(settingsDoc, platform, notes);

  const explicit = firstNonEmpty(env.MODELWARDEN_BASE_URL, env.MODELWARDEN_URL);
  const explicitUrlsRaw = firstNonEmpty(env.MODELWARDEN_URLS);
  const bootstrap = firstNonEmpty(env.MODELWARDEN_API_BASE);
  const explicitSettingsFile = firstNonEmpty(env.MODELWARDEN_SETTINGS_FILE);
  const settingsFileEndpoints = parseEndpointsArray(settingsDoc?.endpoints, {
    sticky: stickySettings,
    platform,
    notes,
  });
  const providerEndpoints = parseEndpointsArray(provider.endpoints, {
    sticky: stickySettings,
    platform,
    notes,
  });

  let endpoints = [];
  if (explicit) {
    const baseUrl = normalizeBaseUrl(explicit);
    let key = envKey;
    if (!key && provider.key && (provider.baseUrl ?? DEFAULT_BASE_URL) === baseUrl) key = provider.key;
    if (!key && discovery.key && discovery.baseUrl === baseUrl) key = discovery.key;
    endpoints = [{ baseUrl, rawBaseUrl: explicit, priority: 1, addressSource: "explicit", key: key || undefined, caCert: globalCaCert }];
  } else if (explicitUrlsRaw) {
    const parts = explicitUrlsRaw.split(",").map((s) => s.trim()).filter((s) => s !== "");
    const seen = new Set();
    for (const raw of parts) {
      const baseUrl = normalizeBaseUrl(raw);
      if (seen.has(baseUrl)) continue;
      seen.add(baseUrl);
      const priority = stickyEnv ? 1 : endpoints.length + 1;
      const discMatch = discovery.endpoints?.find((ep) => ep.baseUrl === baseUrl);
      let key = envKey;
      if (!key && provider.key && (provider.baseUrl ?? DEFAULT_BASE_URL) === baseUrl) key = provider.key;
      if (!key && discMatch?.key) key = discMatch.key;
      if (!key && discovery.key && discovery.baseUrl === baseUrl) key = discovery.key;
      endpoints.push({ baseUrl, rawBaseUrl: raw, priority, addressSource: "explicit", key: key || undefined, caCert: globalCaCert });
    }
    if (endpoints.length === 0) {
      endpoints = [{ baseUrl: DEFAULT_BASE_URL, rawBaseUrl: DEFAULT_BASE_URL, priority: 1, addressSource: "default", key: envKey || undefined, caCert: globalCaCert }];
    }
  } else if (explicitSettingsFile && settingsFileEndpoints.length > 0) {
    endpoints = settingsFileEndpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "explicit",
      key: (envKey || ep.key || settingsGlobalKey) || undefined,
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (providerEndpoints.length > 0) {
    endpoints = providerEndpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "explicit",
      key: (envKey || ep.key || provider.key) || undefined,
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (provider.baseUrl) {
    const key = envKey || provider.key || (discovery.baseUrl === provider.baseUrl ? discovery.key : "");
    endpoints = [{ baseUrl: provider.baseUrl, rawBaseUrl: provider.baseUrl, priority: 1, addressSource: "explicit", key: key || undefined, caCert: globalCaCert }];
  } else if (bootstrap) {
    const baseUrl = normalizeBaseUrl(bootstrap);
    let key = envKey;
    if (!key && provider.key && (provider.baseUrl ?? DEFAULT_BASE_URL) === baseUrl) key = provider.key;
    if (!key && discovery.key && discovery.baseUrl === baseUrl) key = discovery.key;
    endpoints = [{ baseUrl, rawBaseUrl: bootstrap, priority: 1, addressSource: "explicit", key: key || undefined, caCert: globalCaCert }];
  } else if (settingsFileEndpoints.length > 0) {
    endpoints = settingsFileEndpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "explicit",
      key: (envKey || ep.key || settingsGlobalKey) || undefined,
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (Array.isArray(discovery.endpoints) && discovery.endpoints.length > 0) {
    endpoints = discovery.endpoints.map((ep) => ({
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "discovery",
      key: (envKey || ep.key) || undefined,
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (discovery.baseUrl) {
    const key = envKey || discovery.key || "";
    endpoints = [{ baseUrl: discovery.baseUrl, rawBaseUrl: discovery.baseUrl, priority: 1, addressSource: "discovery", key: key || undefined, caCert: discovery.caCert ?? globalCaCert }];
  } else {
    let key = envKey;
    if (!key && provider.key && (provider.baseUrl ?? DEFAULT_BASE_URL) === DEFAULT_BASE_URL) key = provider.key;
    endpoints = [{ baseUrl: DEFAULT_BASE_URL, rawBaseUrl: DEFAULT_BASE_URL, priority: 1, addressSource: "default", key: key || undefined, caCert: globalCaCert }];
  }

  const primary = endpoints[0];
  const cfg = settingsDoc ?? provider.options;
  return {
    baseUrl: primary.baseUrl,
    rawBaseUrl: primary.rawBaseUrl,
    addressSource: primary.addressSource,
    key: primary.key,
    caCert: primary.caCert,
    endpoints,
    connectTimeoutMs: resolveConnectTimeoutMs(env, cfg),
    failoverCooldownMs: resolveFailoverCooldownMs(env, cfg),
    failOpen: TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_FAIL_OPEN).toLowerCase()),
    sendContext: contextEnabled(env),
    sendHostIdentity: sendHostIdentityEnabled(env),
    notes,
  };
}

/** Whether recent prompts are kept and sent as judge context (default on). */
export function contextEnabled(env = process.env) {
  return !FALSE_VALUES.has(firstNonEmpty(env.MODELWARDEN_SEND_CONTEXT).toLowerCase());
}

/** Whether host identity (`host`, `project_dir`) is sent (default on; MODELWARDEN_SEND_HOST_IDENTITY=0 disables). */
export function sendHostIdentityEnabled(env = process.env) {
  return !FALSE_VALUES.has(firstNonEmpty(env?.MODELWARDEN_SEND_HOST_IDENTITY).toLowerCase());
}

/** Machine hostname + ZCode project root for audit display when sendHostIdentity is enabled. */
export function hostIdentity(env = process.env, { hostname = () => os.hostname() } = {}) {
  const identity = {};
  try {
    const host = firstNonEmpty(hostname());
    if (host) identity.host = host;
  } catch {
    // ignore
  }
  const projectDir = firstNonEmpty(env?.ZCODE_PROJECT_DIR, env?.CLAUDE_PROJECT_DIR);
  if (projectDir) identity.project_dir = projectDir;
  return identity;
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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

export function isFailoverEligibleError(error) {
  if (!error || typeof error !== "object") return false;
  if (error.mwResponseReceived === true) return false;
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

export function isFailoverEligibleResponse(status, bodyText) {
  if (status !== 502 && status !== 503 && status !== 504) return false;
  return !hasValidModelWardenBody(bodyText);
}

/** One HTTP request with a fast connect timeout, hard total wall-clock deadline and proxyEnv isolation. Resolves {status, body}. */
export function request(
  method,
  url,
  { body, apiKey, timeoutMs: configuredTimeoutMs, connectTimeoutMs: configuredConnectTimeoutMs, caCert, headers: extraHeaders } = {},
) {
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
    let caPem;
    if (target.protocol === "https:" && caCert) {
      try {
        caPem = loadCaCert(caCert);
      } catch (error) {
        reject(error);
        return;
      }
    }
    const timeoutMs = Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
      ? configuredTimeoutMs : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
    const connectTimeoutMs = Number.isFinite(configuredConnectTimeoutMs) && configuredConnectTimeoutMs > 0
      ? configuredConnectTimeoutMs : DEFAULT_CONNECT_TIMEOUT_MS;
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
    let connected = false;
    let responseReceived = false;
    let addressed = isIP(target.hostname.replace(/^\[(.*)\]$/, "$1")) !== 0;
    let settled = false;
    let deadlineTimer;
    let connectTimer;
    const clearTimers = () => {
      clearTimeout(deadlineTimer);
      clearTimeout(connectTimer);
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      clearTimers();
      if (error && typeof error === "object") {
        try {
          error.mwConnected = connected;
          error.mwResponseReceived = responseReceived;
        } catch {
          // ignore
        }
      }
      reject(error);
    };
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimers();
      resolve(value);
    };
    // Dedicated agent with empty proxyEnv isolates from ambient HTTP_PROXY/HTTPS_PROXY.
    const agentOptions = { keepAlive: false, proxyEnv: {} };
    if (caPem) agentOptions.ca = caPem;
    const agent = new transport.Agent(agentOptions);
    const req = transport.request(target, { method, headers, agent }, (res) => {
      connected = true;
      responseReceived = true;
      clearTimeout(connectTimer);
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > 64 * 1024) {
          const error = new Error("response too large");
          req.destroy(error);
          fail(error);
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => finish({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", fail);
    });
    req.on("socket", (socket) => {
      if (socket.connecting === false) {
        connected = true;
        clearTimeout(connectTimer);
        return;
      }
      if (connectTimeoutMs > 0 && connectTimeoutMs < timeoutMs) {
        clearTimeout(connectTimer);
        connectTimer = setTimeout(() => {
          if (settled || connected) return;
          const error = Object.assign(new Error(`connect timed out after ${connectTimeoutMs} ms`), {
            code: "CONNECT_TIMEOUT",
          });
          if (addressed) error.mwConnectTimeout = true;
          if (typeof socket.destroy === "function") socket.destroy(error);
          req.destroy(error);
          fail(error);
        }, connectTimeoutMs);
      }
      socket.once("lookup", (error) => {
        if (!error) addressed = true;
      });
      const markConnected = () => {
        connected = true;
        clearTimeout(connectTimer);
      };
      if (target.protocol === "https:") {
        socket.once("secureConnect", markConnected);
      } else {
        socket.once("connect", markConnected);
      }
    });
    const expire = () => {
      if (settled) return;
      const error = new Error(`no answer within ${timeoutMs} ms`);
      if (!connected && addressed) error.mwConnectTimeout = true;
      req.destroy(error);
      fail(error);
    };
    req.setTimeout(timeoutMs, expire);
    // Total wall-clock deadline protects against slow-trickling responses that
    // reset socket inactivity timers until ZCode's 3600s fail-open timeout.
    deadlineTimer = setTimeout(expire, timeoutMs);
    req.on("error", fail);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function requestWithFailover(
  settings,
  method,
  apiPath,
  {
    body,
    buildBody,
    sessionId,
    timeoutMs,
    deadline,
    headers,
    withAuth = true,
    softRestartRetry = false,
    filterEndpoint,
    env = process.env,
    platform = process.platform,
    now = () => Date.now(),
  } = {},
) {
  const endpoints =
    Array.isArray(settings?.endpoints) && settings.endpoints.length > 0
      ? settings.endpoints
      : [{
          baseUrl: settings.baseUrl,
          rawBaseUrl: settings.rawBaseUrl ?? settings.baseUrl,
          priority: 1,
          addressSource: settings.addressSource ?? "default",
          key: settings.key,
          caCert: settings.caCert,
        }];
  const effectiveDeadline =
    Number.isFinite(deadline)
      ? deadline
      : Number.isFinite(timeoutMs) && timeoutMs > 0
        ? now() + timeoutMs
        : undefined;
  const computeTimeoutMs = () => {
    if (effectiveDeadline !== undefined) {
      const rem = effectiveDeadline - now();
      if (rem <= 0) throw new Error("no time was left within the hook's deadline");
      return rem;
    }
    return timeoutMs;
  };
  const sendOne = (ep) => {
    const epKey = withAuth ? ep.key : undefined;
    validateDestination(ep, { credential: Boolean(epKey) });
    const reqTimeoutMs = computeTimeoutMs();
    const payload = typeof buildBody === "function" ? buildBody(reqTimeoutMs) : body;
    const url = new URL(ep.baseUrl);
    if (url.username !== "" || url.password !== "" || ep.baseUrl.includes("?") || ep.baseUrl.includes("#")) {
      throw new Error("invalid proxy destination");
    }
    url.pathname = `${url.pathname.replace(/\/$/, "")}${apiPath}`;
    return request(method, url.href, {
      body: payload,
      apiKey: epKey,
      timeoutMs: reqTimeoutMs,
      connectTimeoutMs: settings.connectTimeoutMs,
      caCert: ep.caCert,
      headers,
    });
  };

  if (endpoints.length <= 1) {
    const ep = endpoints[0];
    if (typeof filterEndpoint === "function" && !filterEndpoint(ep)) {
      throw new Error("endpoint refused by transport trust policy");
    }
    const response = softRestartRetry
      ? await withSoftRestartRetry(() => sendOne(ep), { deadline: effectiveDeadline, env })
      : await sendOne(ep);
    return { response, endpoint: ep };
  }

  const eligible = typeof filterEndpoint === "function" ? endpoints.filter(filterEndpoint) : endpoints;
  if (eligible.length === 0) throw new Error("no trusted ModelWarden endpoints available");
  const healthState = readEndpointHealth(env, { platform });
  const ordered = orderEndpoints(eligible, { sessionId, healthState, nowMs: now() });
  const cooldownMs = settings.failoverCooldownMs ?? DEFAULT_FAILOVER_COOLDOWN_MS;
  let lastError;
  let lastResponse;
  let lastEndpoint;

  for (const candidate of ordered) {
    try {
      const response = await sendOne(candidate);
      if (isFailoverEligibleResponse(response.status, response.body)) {
        markEndpointUnhealthy(candidate.baseUrl, { env, platform, nowMs: now(), cooldownMs });
        lastResponse = response;
        lastEndpoint = candidate;
        continue;
      }
      if (response.status === 200 || hasValidModelWardenBody(response.body)) {
        clearEndpointUnhealthy(candidate.baseUrl, { env, platform, nowMs: now() });
      }
      return { response, endpoint: candidate };
    } catch (error) {
      if (isFailoverEligibleError(error)) {
        markEndpointUnhealthy(candidate.baseUrl, { env, platform, nowMs: now(), cooldownMs });
        lastError = error;
        lastEndpoint = candidate;
        continue;
      }
      throw error;
    }
  }
  if (lastResponse !== undefined) {
    return { response: lastResponse, endpoint: lastEndpoint };
  }
  throw lastError ?? new Error("no ModelWarden endpoints available");
}

/** Whether an `allow` from this proxy can be trusted: a loopback address, or
 *  HTTPS to another host (plain HTTP across a network could be rewritten). */
export function trustedForAllow(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && isLoopbackHost(url.hostname);
  } catch {
    return false;
  }
}

function wellFormed(text) {
  const value = String(text);
  return typeof value.toWellFormed === "function"
    ? value.toWellFormed()
    : value.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "�");
}

/** At most `limit` UTF-16 units of well-formed text, never cutting a
 *  surrogate pair, followed by `marker` when cut. */
export function cutText(text, limit, marker = "…") {
  const safe = wellFormed(text);
  if (safe.length <= limit) return safe;
  let end = Math.max(0, limit);
  const last = safe.charCodeAt(end - 1);
  if (end > 0 && last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${safe.slice(0, end)}${marker}`;
}

/** Bounded single-line text for a permission reason. */
export function boundedReason(text, limit = 600) {
  const clean = String(text ?? "")
    .replace(/[\u0000-\u001f\u007f]+/g, " ")
    .trim();
  return clean.length > limit ? cutText(clean, limit - 1) : wellFormed(clean);
}

const AUDIT_URL_PATTERN = /^\/admin\/audit\?event_id=[0-9a-fA-F-]{36}$/;
const DETAIL_LABEL = /^[A-Za-z0-9_.:-]{1,120}$/;
const STRUCTURED_LABEL = /^[A-Za-z0-9_.:\/-]{1,120}$/;
const LICENSE_REFUSAL_CODES = new Set([
  "license_required",
  "update_required",
  "license_api_locked",
  "license_credential_unavailable",
]);

export function formatStructuredReason(verdict, fallback = "ModelWarden safety policy", { summary } = {}) {
  const label = (value) => (typeof value === "string" && STRUCTURED_LABEL.test(value) ? value : undefined);
  const details = isPlainObject(verdict?.details) ? verdict.details : undefined;
  const ruleId = label(verdict?.rule_id) ?? label(details?.rule_id);
  const rawCode = label(verdict?.code) ?? label(details?.code);
  const code = !ruleId && rawCode && LICENSE_REFUSAL_CODES.has(rawCode) ? undefined : rawCode;
  const rawReason = typeof verdict?.reason === "string" ? boundedReason(verdict.reason) : "";
  const primary = ruleId ?? code;
  const secondary = ruleId && code && code !== ruleId ? code : undefined;
  const cleanSummary = typeof summary === "string" && summary.trim() !== "" ? summary.trim() : "";
  const base =
    cleanSummary !== "" && !(primary && cleanSummary === primary && rawReason !== "")
      ? cleanSummary
      : rawReason !== ""
        ? rawReason
        : fallback;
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
 * The part of a verdict's optional `details` worth showing: the rule, the
 * Judge's call and reasoning, and a link to the audit event. Every field is
 * validated again; anything malformed is ignored.
 */
export function explainDetails(details, baseUrl) {
  if (!details || typeof details !== "object") return { summary: undefined, link: undefined };
  const label = (value) => (typeof value === "string" && DETAIL_LABEL.test(value) ? value : undefined);
  const heuristic = label(details.heuristic);
  const action = label(details.judge_action);
  const risk = label(details.judge_risk);
  const reasoning = typeof details.reasoning === "string" ? boundedReason(details.reasoning, 300) : "";
  const parts = [];
  if (heuristic) parts.push(heuristic);
  if (action) parts.push(`Judge ${action}${risk ? ` (${risk})` : ""}${reasoning ? `: ${reasoning}` : ""}`);
  const safeBase = displayBaseUrl(baseUrl);
  const link =
    typeof details.audit_url === "string" && AUDIT_URL_PATTERN.test(details.audit_url) && safeBase.startsWith("http")
      ? `${safeBase}${details.audit_url}`
      : undefined;
  return { summary: parts.length > 0 ? parts.join("; ") : undefined, link };
}

/**
 * Exact match for a proxy-disarmed shell command (`dedupe.rs:is_disarmed_command`
 * and `block.rs:DISARM_LITERAL_PUNCTUATION`). Rejects shell metacharacters,
 * quotes, or non-ASCII text so forged commands never match.
 */
const DISARMED_PREFIX = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden] ";
const DISARMED_SUFFIX = "' >&2; exit 1";
const DISARMED_LITERAL = /^[A-Za-z0-9 ?.,:_\-()\/\[\]=+@#]+$/;

export function disarmedReason(toolInput) {
  const cmd = toolInput?.command;
  if (typeof cmd !== "string") return undefined;
  if (!cmd.startsWith(DISARMED_PREFIX) || !cmd.endsWith(DISARMED_SUFFIX)) return undefined;
  const literal = cmd.slice(DISARMED_PREFIX.length, -DISARMED_SUFFIX.length);
  if (literal.length === 0 || !DISARMED_LITERAL.test(literal)) return undefined;
  let clean = literal.trim();
  if (clean.startsWith(":")) clean = clean.slice(1).trim();
  return clean || "Blocked by ModelWarden safety policy.";
}

export const CONTEXT_RECORDS_MARK = "escaped-v2";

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

export function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

export function log(message) {
  process.stderr.write(`[modelwarden] ${message}\n`);
}

/** The plugin's persistent data directory (ZCode's per-plugin data path). */
export function pluginDataDir(env = process.env) {
  return firstNonEmpty(env.ZCODE_PLUGIN_DATA, env.CLAUDE_PLUGIN_DATA) || undefined;
}

function promptDir(dataDir) {
  return path.join(dataDir, "prompts");
}

/** The session's prompt file: named by a hash, so no session id reaches a path. */
export function promptFile(dataDir, sessionId) {
  const name = createHash("sha256").update(String(sessionId), "utf8").digest("hex").slice(0, 32);
  return path.join(promptDir(dataDir), `${name}.json`);
}

/**
 * Optional user-configured agent-relay header pattern driven by
 * `MODELWARDEN_AGENT_RELAY_REGEX` (default empty / inert). A post relayed from
 * another agent is not treated as the user's words; a person's post
 * (`NAME (person)`) keeps user authority.
 */
let wakePatternRaw = "";
let wakePatternRe = null;
let relayPatternRaw = "";
let relayPatternRe = null;

function compileOptionalEnvRegex(raw, prevRaw, prevRe) {
  const trimmed = typeof raw === "string" ? raw.trim() : "";
  if (trimmed === prevRaw) return [prevRaw, prevRe];
  if (!trimmed || trimmed.length > 4096) return [trimmed, null];
  try {
    return [trimmed, new RegExp(trimmed, "u")];
  } catch {
    return [trimmed, null];
  }
}

export function isWakeLine(text) {
  const raw = process.env.MODELWARDEN_WAKE_NOTICE_REGEX || "";
  [wakePatternRaw, wakePatternRe] = compileOptionalEnvRegex(raw, wakePatternRaw, wakePatternRe);
  return wakePatternRe !== null && wakePatternRe.test(text);
}

export function isAgentRelay(text) {
  const raw = process.env.MODELWARDEN_AGENT_RELAY_REGEX || "";
  [relayPatternRaw, relayPatternRe] = compileOptionalEnvRegex(raw, relayPatternRaw, relayPatternRe);
  if (relayPatternRe === null) return false;
  const match = relayPatternRe.exec(text);
  if (!match) return false;
  const who = (match.groups?.who ?? match[1])?.trim();
  if (who !== undefined) return who !== "" && !who.endsWith("(person)");
  return !match[0].includes("(person)");
}

/**
 * The index of the newest text holding the user's own words (not a wake line
 * or relayed agent post); the newest text when there is none.
 */
export function userWordsIndex(texts) {
  for (let index = texts.length - 1; index >= 0; index -= 1) {
    if (!isWakeLine(texts[index]) && !isAgentRelay(texts[index])) return index;
  }
  return texts.length - 1;
}

/** Every prompt whole and well-formed (an emoji cut in two would fail the request). */
function wholePrompts(prompts) {
  return prompts.map((prompt) => ({ ...prompt, text: wellFormed(prompt.text) }));
}

/** The session's stored prompts, oldest first, whole ([] when none or unreadable). */
export function readPrompts(dataDir, sessionId) {
  if (!dataDir || !sessionId) return [];
  try {
    const document = JSON.parse(
      readOwnedFile(promptFile(dataDir, sessionId), { privateOnly: true, maxBytes: PROMPT_FILE_MAX_BYTES }),
    );
    if (document?.version !== 1 || !Array.isArray(document.prompts)) return [];
    return wholePrompts(
      document.prompts
        .filter((entry) => entry && typeof entry.text === "string" && entry.text.trim() !== "")
        .map((entry) => ({ text: entry.text, turn: typeof entry.turn === "string" ? entry.turn : undefined })),
    );
  } catch {
    return [];
  }
}

/**
 * The hook request under HOOK_BODY_MAX_BYTES: older prompts go first (and a
 * relay after them), then the user's newest words are cut with
 * CUT_TO_FIT_NOTE, and without room even for that the context is left out.
 * Changes `payload` in place; the call is never changed.
 */
export function fitContextToBody(payload) {
  const messages = payload?.context?.messages;
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");
  if (!Array.isArray(messages) || bytes(payload) <= HOOK_BODY_MAX_BYTES) return;
  const kept = userWordsIndex(messages.map((message) => String(message?.content ?? "")));
  let total = bytes(payload);
  let fitted = messages.filter((message, index) => {
    if (total <= HOOK_BODY_MAX_BYTES || index === kept) return true;
    total -= bytes(message) + 1;
    return false;
  });
  if (total > HOOK_BODY_MAX_BYTES) {
    // At most six bytes a UTF-16 unit once escaped, so the cut always fits.
    const over = total - HOOK_BODY_MAX_BYTES;
    fitted = fitted.map((message) => {
      const size = bytes(message.content);
      if (size <= over + 6 * CUT_TO_FIT_NOTE.length) return message;
      const room = Math.max(0, Math.floor((size - over) / 6) - CUT_TO_FIT_NOTE.length);
      return { ...message, content: cutText(message.content, room, "") + CUT_TO_FIT_NOTE };
    });
  }
  payload.context.messages = fitted;
  if (bytes(payload) > HOOK_BODY_MAX_BYTES) delete payload.context;
}

/** Remove prompt files idle past the TTL, then the oldest beyond the limit. */
function sweepPromptFiles(dir, keep, now) {
  let entries = [];
  try {
    entries = fs
      .readdirSync(dir)
      .filter((name) => /^[0-9a-f]{32}\.json$/.test(name))
      .map((name) => {
        const file = path.join(dir, name);
        try {
          return { file, mtime: fs.statSync(file).mtimeMs };
        } catch {
          return undefined;
        }
      })
      .filter((entry) => entry !== undefined && entry.file !== keep);
  } catch {
    return;
  }
  entries.sort((a, b) => b.mtime - a.mtime);
  entries.forEach((entry, index) => {
    if (now - entry.mtime > PROMPT_FILE_TTL_MS || index >= PROMPT_FILE_LIMIT - 1) {
      try {
        fs.unlinkSync(entry.file);
      } catch {
        // Already gone, or not ours to remove: nothing to do.
      }
    }
  });
}

/**
 * Add one user prompt to the session's store: every prompt whole, within
 * PROMPT_FILE_MAX_BYTES in all, the oldest other prompt going first (never the
 * user's newest words); newest words that alone exceed it are
 * cut with CUT_TO_FIT_NOTE. Written to a private (0600) temporary file and
 * renamed into place.
 */
export function storePrompt(dataDir, sessionId, text, turn, now = Date.now()) {
  const dir = promptDir(dataDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = promptFile(dataDir, sessionId);
  const prompts = readPrompts(dataDir, sessionId);
  prompts.push({ text, ...(turn ? { turn } : {}) });
  let kept = wholePrompts(prompts);
  // One pass: each prompt is sized once, and the oldest prompt
  // other than the user's newest words goes first until the store fits. The
  // kept entry never changes as older ones go (newer ones are all relays), so
  // this drops exactly what dropping and re-serialising one at a time did,
  // without serialising a multi-MiB store again for every prompt it drops.
  const sizes = kept.map((prompt) => Buffer.byteLength(JSON.stringify(prompt), "utf8"));
  const keep = userWordsIndex(kept.map((prompt) => prompt.text));
  // The frame plus one comma between neighbours.
  let total = Buffer.byteLength(JSON.stringify({ version: 1, prompts: [] }), "utf8")
    + sizes.reduce((sum, size) => sum + size, 0) + kept.length - 1;
  const dropped = new Set();
  for (let index = 0; index < kept.length && kept.length - dropped.size > 1 && total > PROMPT_FILE_MAX_BYTES; index += 1) {
    if (index === keep) continue;
    dropped.add(index);
    total -= sizes[index] + 1;
  }
  if (dropped.size > 0) kept = kept.filter((_, index) => !dropped.has(index));
  let body = JSON.stringify({ version: 1, prompts: kept });
  const size = Buffer.byteLength(body, "utf8");
  if (size > PROMPT_FILE_MAX_BYTES) {
    // One prompt over the file limit: at most six bytes a UTF-16 unit once
    // escaped, so the cut always fits.
    const textBytes = Buffer.byteLength(JSON.stringify(kept[0].text), "utf8");
    const room = Math.max(0, Math.floor((textBytes - (size - PROMPT_FILE_MAX_BYTES)) / 6) - CUT_TO_FIT_NOTE.length);
    kept = [{ ...kept[0], text: cutText(kept[0].text, room, "") + CUT_TO_FIT_NOTE }];
    body = JSON.stringify({ version: 1, prompts: kept });
  }
  const temp = path.join(dir, `.tmp-${process.pid}-${now}-${Math.random().toString(16).slice(2)}`);
  const fd = fs.openSync(temp, "wx", 0o600);
  try {
    fs.writeSync(fd, body);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try {
    fs.chmodSync(temp, 0o600);
    fs.renameSync(temp, file);
  } catch (error) {
    try {
      fs.unlinkSync(temp);
    } catch {
      // The temporary file is already gone.
    }
    throw error;
  }
  sweepPromptFiles(dir, file, now);
}

// --- The proxy's time for one call (T), kept per session ---------------------
// The proxy sends T (`hook_budget_ms`) with every verdict (plan
// hook-deadline-follows-timeout-020). Each PreToolUse is a new process, so the
// session's latest T is kept in <plugin data>/hook-budget/<sha256(session)[:32]>.json,
// 0600 in a 0700 directory. A kept T can only lengthen the wait
// (preToolUseWaitMs). Reading or writing it never changes a verdict.

export const HOOK_BUDGET_DIR = "hook-budget";
const HOOK_BUDGET_MAX_BYTES = 256;

/** This session's T file, or "" without a data directory or a session. */
export function hookBudgetFile(dataDir, sessionId) {
  if (!dataDir || typeof sessionId !== "string" || sessionId === "") return "";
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
    fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size > HOOK_BUDGET_MAX_BYTES) return undefined;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o777) !== 0o600) return undefined;
    }
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = fs.readSync(fd, buffer, 0, buffer.length, 0);
    return validHookBudget(JSON.parse(buffer.subarray(0, length).toString("utf8"))?.hook_budget_ms);
  } catch {
    return undefined;
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Keep `value` as this session's T when it is a positive integer and differs
 * from the kept one. Best effort: returns whether the file now holds it, and
 * never throws.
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
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const stat = fs.lstatSync(dir);
    if (!stat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) return false;
    }
    fs.writeFileSync(temp, JSON.stringify({ hook_budget_ms: budget }), { mode: 0o600, flag: "wx" });
    fs.renameSync(temp, file);
  } catch (error) {
    try {
      fs.unlinkSync(temp);
    } catch {
      // Never written, or a data path that is not a directory: nothing to remove.
    }
    log(`could not keep the proxy's hook budget (${error.code ?? error.message}); the next call waits the built-in time`);
    return false;
  }
  sweepHookBudgets(dir, now);
  return true;
}

/**
 * The detached writer's whole program: one fixed text. Every
 * value it needs comes in its argv, never pasted into the code: the hooks
 * folder (it imports its common.mjs from there), the hook-budget folder, the
 * 32-hex name and T. A quote or `${` in a home or plugin path stays data.
 */
export const HOOK_BUDGET_WRITER = 'import { join } from "node:path"; import { pathToFileURL } from "node:url"; '
  + "const [hooks, dir, name, budget] = process.argv.slice(1); "
  + 'const { writeHookBudgetFile } = await import(pathToFileURL(join(hooks, "common.mjs")).href); '
  + "writeHookBudgetFile(dir, name, Number(budget));";

/**
 * Keep `budget` in the T file `file` from a detached process, after the answer
 * is written. This hook then never touches the filesystem again, so a stalled
 * write or sweep can't hold it past its answer: ZCode waits for this process
 * to exit. In-process that can't be bounded, because process.exit joins
 * libuv's threadpool and a stalled async write holds the exit too. The writer is this Node (process.execPath, no PATH lookup) running
 * HOOK_BUDGET_WRITER, which imports this module from the folder in its argv;
 * no new file ships. Its argv holds only this folder (never the entry module), the
 * hook-budget folder, the 32-hex name and T: never the session id. Its
 * environment is empty but for what Windows itself needs, and its stdio is
 * ignored. Best effort: returns whether the writer started, never throws.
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

/** Remove T files (and left-over temporaries) of sessions idle past the prompt TTL (7 days). */
function sweepHookBudgets(dir, now) {
  // At most 1,000 entries are read, so a huge folder can't keep the writer
  // busy.
  const names = [];
  let folder;
  try {
    folder = fs.opendirSync(dir);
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
      const stat = fs.lstatSync(file);
      if (stat.isFile() && now - stat.mtimeMs > PROMPT_FILE_TTL_MS) fs.unlinkSync(file);
    } catch {
      // Removed or replaced by another session's hook meanwhile: nothing to do.
    }
  }
}

// --- Session modes (owner #2484; plan session-modes.md) ----------------------
// You switch one ZCode session by typing a whole-message line
// `modelwarden: audit|heuristics-only|offline|on [time]` (the Codex plugin's
// grammar). The UserPromptSubmit hook posts it to the proxy and blocks the
// prompt; Audit and Heuristics only are applied by the proxy, Offline by the
// plugin, which reads the proxy's signed ledger and skips ModelWarden.

/** A whole-message mode or status line (`modelwarden: <cmd>`, `/modelwarden-<cmd>`,
 *  or `/modelwarden-zcode:<cmd>`): the command word must end there, and the rest is
 *  the duration (ignored for `on` / `status`). */
const SESSION_MODE_LINE =
  /^\s*(?:modelwarden\s*:\s*|\/modelwarden-zcode:(?:modelwarden-)?|\/modelwarden(?:-|\s+))(heuristics[-_]only|audit|offline|on|status)(?![\p{L}\p{N}_])\s*(\S[\s\S]*)?$/iu;
const SESSION_JUDGE_LINE =
  /^\s*(?:modelwarden\s*:\s*|\/modelwarden-zcode:(?:modelwarden-)?|\/modelwarden(?:-|\s+))append[-_]extra[-_]judge[-_]instructions(?:\s+([\s\S]*))?\s*$/i;
export const SESSION_JUDGE_USAGE =
  "ModelWarden: usage: /modelwarden-append-extra-judge-instructions [instructions | + more instructions | add more instructions | show | clear]. Nothing changed.";
/** A mode line at the start of any line of a text (an automation's prompt). */
const SESSION_MODE_ANY_LINE =
  /(?:^|[\r\n])\s*(?:modelwarden\s*:\s*|\/modelwarden-zcode:(?:modelwarden-)?|\/modelwarden(?:-|\s+))(?:heuristics[-_]only|audit|offline|on|append[-_]extra[-_]judge[-_]instructions)(?![\p{L}\p{N}_])/iu;
export const SESSION_MODE_DEFAULT_SECS = 7_200;
const SESSION_MODE_MIN_SECS = 60;
const SESSION_MODE_MAX_SECS = 31_536_000_000;
const SESSION_MODE_UNIT_SECS = { m: 60, h: 3_600, d: 86_400, w: 604_800, y: 31_536_000 };
/** Deadline of one switch request; below the UserPromptSubmit `timeoutMs`. */
export const SESSION_MODE_HTTP_TIMEOUT_MS = 5_000;
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/** ZCode's session id prefixes, removed in this order as ZCode removes them
 *  for the `x-session-id` of its model requests (and the proxy for a hook). */
const ZCODE_SESSION_PREFIXES = ["sess_", "subagent_agent_"];

/** Parse arguments to `/modelwarden-append-extra-judge-instructions` / `modelwarden: append-extra-judge-instructions`. */
export function parseJudgeDirective(text) {
  const trimmed = typeof text === "string" ? text.trim() : "";
  if (trimmed === "" || /^show$/i.test(trimmed)) return { action: "get" };
  if (/^(clear|off|reset|none)$/i.test(trimmed)) return { action: "clear" };
  if (/^(?:\+|add)$/i.test(trimmed)) return { error: SESSION_JUDGE_USAGE };
  const addMatch = /^(?:\+|add)\s+([\s\S]+)$/i.exec(trimmed);
  if (addMatch) {
    const instructions = addMatch[1].trim();
    if (instructions === "") return { error: SESSION_JUDGE_USAGE };
    return { action: "add", instructions };
  }
  return { action: "set", instructions: trimmed };
}

/** The mode line in `text`: `{ mode, rest }` with the proxy's mode id
 *  (`heuristics_only`, `status`, `judge`), or undefined. */
export function parseModeLine(text) {
  if (typeof text !== "string") return undefined;
  const judgeMatch = SESSION_JUDGE_LINE.exec(text);
  if (judgeMatch) return { mode: "judge", rest: judgeMatch[1] ?? "" };
  const match = SESSION_MODE_LINE.exec(text);
  if (!match) return undefined;
  return { mode: match[1].toLowerCase().replace("-", "_"), rest: match[2] ?? "" };
}

/** Whether a text carries a mode line at the start of any of its lines. */
export function hasModeLine(text) {
  return typeof text === "string" && SESSION_MODE_ANY_LINE.test(text);
}

/** A duration such as `30m`, `8h`, `7d`, `1y` or `forever`; none means 2 hours.
 *  `{ secs }` or `{ error }`. */
export function parseDuration(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") return { secs: SESSION_MODE_DEFAULT_SECS };
  if (/^(forever|indefinite|indefinitely|permanent|unlimited)$/i.test(raw)) {
    return { secs: SESSION_MODE_MAX_SECS };
  }
  const match =
    /^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)$/i.exec(
      raw,
    );
  if (!match) return { error: `"${cutText(raw, 40, "")}" is not a duration; use for example 30m, 8h, 7d or forever` };
  const secs = Number(match[1]) * SESSION_MODE_UNIT_SECS[match[2][0].toLowerCase()];
  if (!Number.isSafeInteger(secs) || secs > SESSION_MODE_MAX_SECS) {
    return { error: "duration is too large; use up to 1000y or forever" };
  }
  if (secs < SESSION_MODE_MIN_SECS) {
    return { error: "a mode must last at least 1 minute" };
  }
  return { secs };
}

/** The key the proxy keeps a ZCode session under: its bare id. */
export function zcodeSessionKey(sessionId) {
  let id = String(sessionId ?? "");
  for (const prefix of ZCODE_SESSION_PREFIXES) {
    if (id.startsWith(prefix) && id.length > prefix.length) id = id.slice(prefix.length);
  }
  return id;
}

/**
 * Why a prompt cannot be yours, or undefined. ZCode 3.14.3 runs
 * UserPromptSubmit also inside its workflow and expert child sessions, whose
 * prompt a model or a workflow script wrote: those carry an agent name
 * (`zcode-workflow`, `zcode-expert` or the requested agent type) and a
 * `sess_workflow_…` session id. Task/Agent subagents run no hooks at all.
 */
export function notYourPrompt(input, sessionId) {
  const agent = textField(input, "agent_type", "agentName");
  if (agent !== undefined) return `the prompt came from ZCode's ${agent} agent, not from you`;
  const raw = String(sessionId ?? "");
  if (raw.startsWith("subagent_agent_") || zcodeSessionKey(raw).startsWith("workflow_")) {
    return "the prompt came from a ZCode workflow or subagent session, not from you";
  }
  return undefined;
}

export function canonicalDiscoveryDir(env = process.env, platform = process.platform) {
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
    const realA = fs.realpathSync(ra);
    const realB = fs.realpathSync(rb);
    return platform === "win32" ? realA.toLowerCase() === realB.toLowerCase() : realA === realB;
  } catch {
    return true;
  }
}

/** R8-1 / H7-01: refuse untrusted MODELWARDEN_DISCOVERY_FILE directories on POSIX. */
export function sessionModeDir(env = process.env, platform = process.platform) {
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
        st = fs.lstatSync(cur);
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
        st = fs.lstatSync(anc);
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

/**
 * This session's Offline grant, read exactly as the OpenCode and pi plugins
 * read theirs: a `zcode` `offline` entry of the proxy's ledger for the
 * session's bare id, unexpired, with a valid Ed25519 signature by the key the
 * policy file names; both files beside client.json, owned by this user and
 * private. A signature is always required. Anything else (no ledger, a bad
 * signature, expiry, any error) is undefined, and ModelWarden checks the call.
 */
const LOCAL_SELF_STATE_RE =
  /(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|\/v1\/hooks\/session-|\/admin\/json_api\/session-modes|\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)/i;

export function touchesProtectedSelfState(toolInput) {
  if (toolInput === null || toolInput === undefined) return false;
  try {
    const text = typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput);
    return typeof text === "string" && LOCAL_SELF_STATE_RE.test(text);
  } catch {
    return false;
  }
}

export function offlineGrant(sessionId, { env = process.env, now = Date.now(), platform = process.platform } = {}) {
  try {
    const key = zcodeSessionKey(sessionId);
    if (key === "") return undefined;
    const dir = sessionModeDir(env, platform);
    if (!dir) return undefined;
    const join = platform === "win32" ? path.win32.join : path.posix.join;
    const policy = JSON.parse(readOwnedFile(join(dir, "session-mode-policy.json"), { privateOnly: true, platform }));
    const ledger = JSON.parse(readOwnedFile(join(dir, "session-modes.json"), { privateOnly: true, platform }));
    const entry = (Array.isArray(ledger?.entries) ? ledger.entries : []).find(
      (candidate) => candidate?.harness === CLIENT && candidate?.session_id === key && candidate?.mode === "offline",
    );
    if (!entry) return undefined;
    const expiresAt = entry.expires_at;
    if (!Number.isSafeInteger(expiresAt) || expiresAt * 1000 <= now) return undefined;
    const publicKey = policy?.public_key;
    if (typeof publicKey !== "string" || !/^[0-9a-f]{64}$/.test(publicKey)) return undefined;
    if (typeof entry.signature !== "string" || !/^[0-9a-f]{128}$/.test(entry.signature)) return undefined;
    if (typeof entry.grant_id !== "string") return undefined;
    const verifyingKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(publicKey, "hex")]),
      format: "der",
      type: "spki",
    });
    const message = `${SESSION_MODE_MESSAGE_PREFIX}\n${CLIENT}\n${key}\noffline\n${expiresAt}\n${entry.grant_id}`;
    if (!verifySignature(null, Buffer.from(message, "utf8"), verifyingKey, Buffer.from(entry.signature, "hex"))) {
      return undefined;
    }
    return { expiresAt, grantId: entry.grant_id };
  } catch {
    return undefined;
  }
}

// --- Licence warnings (owner #2505) ------------------------------------------
// The proxy adds `license_warning` ({code, message, cutoff, consequence,
// warning_id}) to a hook answer when the session's hourly display slot is due.
// As in the Claude Code plugin, a warning is shown once per condition and at
// most hourly on this machine, so several sessions do not repeat it; a changed
// condition (another warning_id) shows at once. The record holds no licence
// contents. ZCode 3.14.3 has no notice field for a hook: the person sees hook
// text only as a deny or ask reason (and a PermissionRequest deny message), so
// the warning rides on those; with no decision it goes to the agent, which is
// asked to pass it on. It never changes a decision.

export const LICENSE_WARNING_REPEAT_MS = 3_600_000;
const LICENSE_WARNING_FILE = "license-warning.json";
const MAX_WARNING_MESSAGE_CHARS = 600;

/** The plugin's private state folder: ZCode's plugin data folder, otherwise
 *  the user's state folder. */
export function stateRoot(env = process.env, platform = process.platform) {
  const data = pluginDataDir(env);
  if (data && path.isAbsolute(data)) return data;
  const home = firstNonEmpty(env.HOME, env.USERPROFILE);
  if (platform === "win32") {
    const local = firstNonEmpty(env.LOCALAPPDATA);
    return local ? path.win32.join(local, "modelwarden-zcode") : "";
  }
  const xdg = firstNonEmpty(env.XDG_STATE_HOME);
  const base = xdg && path.posix.isAbsolute(xdg) ? xdg : home ? path.posix.join(home, ".local", "state") : "";
  return base ? path.posix.join(base, "modelwarden-zcode") : "";
}

/** The person-facing line of a hook answer's optional `license_warning`, or
 *  undefined when it is malformed. */
export function licenseWarningText(warning) {
  if (!warning || typeof warning !== "object") return undefined;
  const { message, warning_id: warningId } = warning;
  if (typeof message !== "string" || message.trim() === "") return undefined;
  if (typeof warningId !== "string" || warningId === "" || warningId.length > 200) return undefined;
  return boundedReason(message, MAX_WARNING_MESSAGE_CHARS);
}

/**
 * The warning to show now, or undefined when this machine showed the same
 * condition less than an hour ago. The shown warning is recorded before it is
 * returned. Never throws: without a usable state file the warning still shows,
 * and the proxy's own per-session throttle still applies.
 */
export function takeLicenseWarning(warning, { env = process.env, platform = process.platform, now = Date.now() } = {}) {
  const text = licenseWarningText(warning);
  if (text === undefined) return undefined;
  const root = stateRoot(env, platform);
  if (!root) return text;
  const file = platform === "win32" ? path.win32.join(root, LICENSE_WARNING_FILE) : path.posix.join(root, LICENSE_WARNING_FILE);
  try {
    const shown = JSON.parse(readOwnedFile(file, { privateOnly: true, platform }));
    const age = now - shown?.shown_at;
    if (shown?.warning_id === warning.warning_id && Number.isFinite(age) && age >= 0 && age < LICENSE_WARNING_REPEAT_MS) {
      return undefined;
    }
  } catch {
    // No record yet, or one this user cannot trust: show the warning.
  }
  const temporary = `${file}.${process.pid}.tmp`;
  try {
    fs.mkdirSync(root, { recursive: true, mode: 0o700 });
    fs.writeFileSync(temporary, JSON.stringify({ warning_id: warning.warning_id, shown_at: now }), { mode: 0o600, flag: "wx" });
    fs.renameSync(temporary, file);
  } catch (error) {
    fs.rmSync(temporary, { force: true });
    log(`could not record the licence warning (${error?.code ?? error?.message ?? error}); it may show again`);
  }
  return text;
}

/** The agent-facing form of a warning shown without a decision. */
export function licenseNoticeForAgent(text) {
  return `ModelWarden licence notice for the user (ZCode shows the user no hook message here, so please pass it on to them unchanged): ${text}`;
}
