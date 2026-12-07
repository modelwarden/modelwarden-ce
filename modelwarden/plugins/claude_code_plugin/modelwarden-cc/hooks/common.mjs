// ModelWarden Claude Code plugin: shared hook helpers.
//
// Zero dependencies. Hook stdout must be empty or exactly one JSON object;
// diagnostics go to stderr only. The client key never reaches stdout, stderr
// or a log line.

import { spawn } from "node:child_process";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import {
  appendFileSync,
  closeSync,
  constants as fsConstants,
  fstatSync,
  fsyncSync,
  lstatSync,
  mkdirSync,
  opendirSync,
  openSync,
  readFileSync,
  readSync,
  readdirSync,
  renameSync,
  rmSync,
  rmdirSync,
  statSync,
  unlinkSync,
  writeFileSync,
  writeSync,
} from "node:fs";
import http from "node:http";
import https from "node:https";
import { isIP } from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { acceptOwnerGrant, ownerModePaths, readOwnerMode, writeOwnerMode } from "./owner-mode.mjs";
import { destinationPolicy, inspectDestination } from "./destination.mjs";

// Provenance belongs to this resolver, never to a hook payload or a caller's
// editable addressSource label. A request capability contains no public URL.
const DISCOVERY_RAW = new WeakMap();
const SNAPSHOT_DETAILS = new WeakMap();
const SETTINGS_META = new WeakMap();
const REQUEST_PLANS = new WeakMap();
const DESTINATION_GUARD_ACTIVE = true;

export const DEFAULT_BASE_URL = "http://127.0.0.1:3758";

/**
 * The plugin's version, mirrored by both plugin.json files. The PreToolUse
 * payload carries it so Audit can name the running plugin build.
 */
export const PLUGIN_VERSION = "0.3.32";

/**
 * Claude Code's own PreToolUse `timeout` in hooks.json. Claude Code 2.1.331
 * honours 3600 s (a hook answering at 3,500 s was neither killed nor ignored;
 * plan hook-deadline-follows-timeout-020, step 0). The plugin's wait stays
 * AGENT_HOOK_MARGIN_MS inside it, so its own fail policy always decides first:
 * Claude Code's timeout blocks the call ("onFailure": "block", Claude Code
 * 2.1.295+) or, on older versions, lets it run unchecked.
 */
export const AGENT_HOOK_TIMEOUT_MS = 3_600_000;
export const AGENT_HOOK_MARGIN_MS = 10_000;
/**
 * The proxy's time for one call (T, `hook_budget_ms`) before it has said one:
 * today's fixed 240 s (wire contract v1.1).
 */
export const DEFAULT_HOOK_BUDGET_MS = 240_000;
/**
 * The built-in wait for one PreToolUse verdict at T = 240 s, measured from the
 * start of the hook and shared by every request it makes (a 401 retry
 * included), with the key helper inside it.
 */
export const PRE_TOOL_USE_HTTP_TIMEOUT_MS = 280_000;
/**
 * The same with fail_open set: shorter, so a slow proxy ends in fail_open's
 * "let the call run" before the fail-closed wait would. At least T + 5 s
 * (contract v1.1: a new plugin never gets less time from the proxy than an old
 * one did), so 250 s since 0.3.30 (was 240 s).
 */
export const PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS = 250_000;

/** The built-in PreToolUse wait for these settings, in milliseconds. */
export function preToolUseDeadlineMs(settings) {
  return settings?.failOpen === true ? PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
}

/** A `hook_budget_ms` worth keeping: a positive integer, else undefined. */
export function validHookBudget(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

/**
 * The PreToolUse wait W for these settings and the proxy's T: the built-in wait
 * moved by however much T exceeds 240 s, never below the built-in wait (a
 * smaller or missing T changes nothing) and never past Claude Code's timeout
 * less the margin.
 */
export function preToolUseWaitMs(settings, budgetMs) {
  const builtIn = preToolUseDeadlineMs(settings);
  const budget = validHookBudget(budgetMs) ?? DEFAULT_HOOK_BUDGET_MS;
  return Math.min(AGENT_HOOK_TIMEOUT_MS - AGENT_HOOK_MARGIN_MS,
    Math.max(builtIn, builtIn + budget - DEFAULT_HOOK_BUDGET_MS));
}
/**
 * Deadline for one tool-outcome report (PostToolUse, PostToolUseFailure,
 * PermissionDenied). Fire-and-forget: the report is informational, so a slow
 * or missing proxy must never hold up the tool; it stays well below the hook
 * `timeout` in hooks.json (10 s).
 */
export const OUTCOME_HTTP_TIMEOUT_MS = 2_000;
/** A key helper that runs longer than this fails (fail policy applies). */
export const KEY_HELPER_TIMEOUT_MS = 10_000;
export const DEFAULT_KEY_HELPER_TTL_SECONDS = 300;
export const KEY_CACHE_FILE = "client-key-cache.json";
const MAX_SMALL_FILE_BYTES = 64 * 1024;
const MAX_HELPER_OUTPUT_BYTES = 16 * 1024;

const TRUE_VALUES = new Set(["1", "true", "yes", "on"]);
const FALSE_VALUES = new Set(["0", "false", "no", "off"]);

/**
 * Bytes read from the end of the session transcript for judge context. The
 * proxy's judge budget decides what the judge is shown, so the plugin sends
 * enough for the largest budget (~28 ms per call on a synthetic transcript).
 */
export const TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024;
/**
 * Wider window searched only when the tail holds no user request. Claude Code
 * transcript entries are often tens of KB each (thinking, tool calls), so in a
 * long agentic turn the user's request can sit well before the tail.
 */
export const REQUEST_SCAN_BYTES = 16 * 1024 * 1024;
/*
 * The plugin keeps no message count, per-message cut or total of its own
 * (owner 2026-11-24, plan hook-deadline-follows-timeout-020): every message and
 * tool-call record in the read windows above goes whole, and the proxy's judge
 * budget decides what the judge reads, exactly as on /v1. Only the transport
 * limit below remains.
 */
/**
 * The hook request is kept under this many bytes (the proxy refuses a body
 * over 10 MiB). Only the context shrinks to fit, oldest first, never the call.
 */
export const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
/** Ends a message cut to fit HOOK_BODY_MAX_BYTES. */
export const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
/** A subagent's task as sent: written by the parent agent, never the user's words. */
export const SUBAGENT_TASK_LABEL = "[subagent task, written by the parent agent] ";
const PENDING_LABEL = "[typed, not yet shown to the agent] ";
const HOOKS_DIR = path.dirname(fileURLToPath(import.meta.url));

/**
 * The launch marker (0.3.31). Claude Code gives a SessionStart hook a file,
 * CLAUDE_ENV_FILE, that it applies before each Bash command, so every process
 * the session starts (a nested `claude -p`, `pi -p`, `codex exec`) inherits
 * MODELWARDEN_LAUNCHED_BY; the pi plugin reads it to treat a launched pi that
 * is not interactive as a subagent. A fixed line, never built from input; the
 * leading newline keeps it on its own line after another hook's unterminated
 * one. Taint only: this plugin never reads it, and it changes neither the
 * session ID, the agent identity nor Offline.
 */
export const LAUNCH_MARKER_LINE = "\nexport MODELWARDEN_LAUNCHED_BY=claude-code\n";

/**
 * Appends LAUNCH_MARKER_LINE to CLAUDE_ENV_FILE when Claude Code gives one
 * (created 0600 if missing). True when written; never throws: a file that
 * cannot be written only leaves the session's processes unmarked.
 */
export function markLaunchedProcesses(env = process.env) {
  const file = env.CLAUDE_ENV_FILE;
  if (typeof file !== "string" || file === "") return false;
  try {
    appendFileSync(file, LAUNCH_MARKER_LINE, { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Codex supplies PLUGIN_ROOT and PLUGIN_DATA for the current hook, with
 * CLAUDE_PLUGIN_ROOT and CLAUDE_PLUGIN_DATA as compatibility aliases. Match
 * this invocation's code AND data directories before resolving settings or
 * reading input. CODEX_* and CLAUDECODE can identify an inherited parent.
 *
 * A Claude child replaces its compatibility data directory with Claude's own
 * plugin data, even when both applications share the same code directory.
 * Conversely, Codex sets both aliases for its own hook even when launched
 * from Claude. Missing/different data markers are ambiguous and retain the
 * Claude fail policy.
 */
export function isCodexHook(env = process.env) {
  if (typeof env.PLUGIN_ROOT !== "string" || env.PLUGIN_ROOT === "") return false;
  if (
    typeof env.PLUGIN_DATA !== "string" || env.PLUGIN_DATA === "" ||
    typeof env.CLAUDE_PLUGIN_DATA !== "string" || env.CLAUDE_PLUGIN_DATA === "" ||
    path.resolve(env.PLUGIN_DATA) !== path.resolve(env.CLAUDE_PLUGIN_DATA)
  ) return false;
  const root = path.resolve(env.PLUGIN_ROOT);
  return (
    (typeof env.CLAUDE_PLUGIN_ROOT === "string" &&
      env.CLAUDE_PLUGIN_ROOT !== "" &&
      root === path.resolve(env.CLAUDE_PLUGIN_ROOT)) ||
    root === path.resolve(HOOKS_DIR, "..")
  );
}

function firstNonEmpty(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value.trim();
  }
  return "";
}

/** Normalize a proxy address to its origin-relative base. */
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

/**
 * Read a small file that must belong to the current user. On POSIX systems a
 * file that another user owns or can write is refused, because it could send
 * this plugin (and its key) to a different server. `privateOnly` also refuses
 * files that others can read. Returns the text, or throws with a short reason.
 */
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

export function readOwnedFile(file, { privateOnly = false, platform = process.platform } = {}) {
  // O_NOFOLLOW | O_NONBLOCK on POSIX: symlinks fail immediately and a FIFO
  // opens without blocking and fails the regular-file check below.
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

/**
 * The directory of the owner's session-mode ledger (plan session-modes.md):
 * the directory of `client.json`, where the proxy writes it.
 */
export function sessionModeDir(env, platform = process.platform) {
  const file = discoveryFilePath(env, platform);
  if (!file) return "";
  return platform === "win32" ? path.win32.dirname(file) : path.posix.dirname(file);
}

function ownerModeDir(env, platform) {
  const directory = sessionModeDir(env, platform);
  return directory ? (platform === "win32" ? path.win32.resolve(directory) : path.posix.resolve(directory)) : "";
}

/** Effective mode before discovery, key helpers, health or hook HTTP work.
 * Once this session enrolls in v2, legacy copies cannot undo its local On,
 * expiry, missing/corrupt state, or a newer owner command. Windows stays on
 * the existing signed-only path until its separate store is approved. */
export function effectiveOfflineMode(harness, sessionId, env = process.env, options = {}) {
  const platform = options.platform ?? process.platform;
  if (typeof sessionId !== "string" || sessionId === "") return undefined;
  const local = readOwnerMode(ownerModeDir(env, platform), harness, sessionId, options);
  if (local.enrolled) return local.mode === "offline" && !local.invalid ? { ...local, authority: "unsigned local owner-command record" } : undefined;
  const signed = offlineMode(harness, sessionId, env, options);
  return signed ? { ...signed, authority: "signed proxy grant", writer: undefined } : undefined;
}

export function hasOwnerModeEnrollment(harness, sessionId, env = process.env, options = {}) {
  if (typeof sessionId !== "string" || sessionId === "") return false;
  const platform = options.platform ?? process.platform;
  return readOwnerMode(ownerModeDir(env, platform), harness, sessionId, options).enrolled;
}

export function setOwnerMode(harness, sessionId, mode, durationSecs, env = process.env, options = {}) {
  const platform = options.platform ?? process.platform;
  return writeOwnerMode(ownerModeDir(env, platform), harness, sessionId, mode, durationSecs,
    options);
}

/** Run only after local intent is durable. Missing legacy files or a failed
 * bookkeeping write cannot invalidate, shorten or resurrect a local mode. */
export function recordOwnerGrant(harness, sessionId, local, grant, env = process.env, options = {}) {
  try {
    const accepted = grant ?? offlineMode(harness, sessionId, env, options);
    if (!accepted) return false;
    return acceptOwnerGrant(ownerModeDir(env, options.platform ?? process.platform),
      harness, sessionId, local.commandId, accepted, options);
  } catch { return false; }
}

export function ownerModeRecordFile(harness, sessionId, env = process.env, options = {}) {
  return ownerModePaths(ownerModeDir(env, options.platform ?? process.platform), harness, sessionId).record;
}

export function offlineNotice(mode, sessionId) {
  const expiry = new Date(mode.expiresAt * 1000).toISOString();
  const writer = mode.writer
    ? `recorded writer ${mode.writer.client}, session ${mode.writer.session_id}, at ${new Date(mode.writer.time * 1000).toISOString()}`
    : "writer recorded by the proxy's legacy signed grant (no local writer timestamp)";
  return `ModelWarden: this call is not checked. Offline applies to Claude Code session ${sessionId} until ${expiry}; ${mode.authority}; ${writer}.`;
}

/** A visible skip, never a native permission Allow. Call before every new
 * target/key/helper/auxiliary request, including a retry after an older call. */
export function reportOffline(harness, sessionId, env = process.env, options = {}) {
  const mode = effectiveOfflineMode(harness, sessionId, env, options);
  if (!mode) return false;
  if (!options?.silent) writeJson({ systemMessage: offlineNotice(mode, sessionId) });
  return true;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";

/**
 * This session's Offline mode, when the owner set one (plan session-modes.md
 * rev 4): an `offline` entry of the proxy's ledger for this harness and
 * session, unexpired, with a valid Ed25519 signature by the key the proxy's
 * policy file names. While it holds, the plugin acts as if ModelWarden were
 * not installed: no request, no verdict. Anything else (no ledger, a file
 * another user can read, no or a bad signature, expiry) returns undefined,
 * so ModelWarden checks the call as usual. A signature is always required:
 * an unsigned entry is never trusted, whatever the policy file says.
 */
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

const OFFLINE_NOTE_VERSION = 1;
const OFFLINE_NOTE_MAX_SECS = 86_400;
const OFFLINE_NOTE_MAX_BYTES = 4_096;
const OFFLINE_NOTE_FUTURE_SKEW_SECS = 60;
const OFFLINE_NOTE_FIELDS = new Set([
  "version",
  "harness",
  "session_id",
  "mode",
  "created_at",
  "expires_at",
  "policy_key",
  "instance",
  "kind",
]);
const SESSION_MODE_POLICY_FILE = "session-mode-policy.json";
const SESSION_MODE_LOCAL_DIR = "session-mode-local";
const LOCAL_REPORT_HTTP_TIMEOUT_MS = 2_000;

function validInstance(instance) {
  return (
    instance !== null &&
    typeof instance === "object" &&
    Number.isSafeInteger(instance.pid) &&
    instance.pid > 0 &&
    typeof instance.started_at === "string" &&
    instance.started_at !== ""
  );
}

function sameInstance(a, b) {
  return validInstance(a) && validInstance(b) && a.pid === b.pid && a.started_at === b.started_at;
}

/**
 * The proxy's unsigned-local Offline policy, when it turns the feature on:
 * a private policy file beside `client.json` with version 1, a valid Ed25519
 * public key, `signed: true`, `offline_when_unreachable: true`, a usable
 * maximum duration and a well-formed instance. Anything else (missing,
 * readable by others, malformed, a field not as expected) is undefined, which
 * keeps today's behaviour. It is always read fresh, never cached. Native
 * Windows has no owner/mode checks for these files yet, so it stays closed.
 */
export function readOfflinePolicy(env = process.env, { platform = process.platform } = {}) {
  if (platform === "win32") return undefined;
  try {
    const dir = sessionModeDir(env, platform);
    if (!dir) return undefined;
    const join = platform === "win32" ? path.win32.join : path.posix.join;
    const policy = JSON.parse(
      readOwnedFile(join(dir, SESSION_MODE_POLICY_FILE), { privateOnly: true, platform }),
    );
    if (!policy || typeof policy !== "object") return undefined;
    if (policy.version !== 1) return undefined;
    if (policy.signed !== true) return undefined;
    if (typeof policy.public_key !== "string" || !/^[0-9a-f]{64}$/.test(policy.public_key)) return undefined;
    if (policy.offline_when_unreachable !== true) return undefined;
    if (!Number.isSafeInteger(policy.max_duration_secs) || policy.max_duration_secs <= 0) return undefined;
    if (!validInstance(policy.instance)) return undefined;
    return policy;
  } catch {
    return undefined;
  }
}

function isPrivateOwnedEntry(file, platform, { directory = false } = {}) {
  const stat = lstatSync(file);
  if (stat.isSymbolicLink()) return false;
  if (directory ? !stat.isDirectory() : !stat.isFile()) return false;
  if (platform !== "win32" && typeof process.getuid === "function") {
    if (stat.uid !== process.getuid()) return false;
    if ((stat.mode & 0o077) !== 0) return false;
  }
  return true;
}

/**
 * The proxy-instance rule (Coordinator #8605). `client.json` is read with the
 * same owned/private checks as the ledger; a real symlink, another owner, a
 * group/world-readable file and malformed content all close the feature.
 * Only an absent file (ENOENT) leaves the policy alone, and the pid may be
 * dead there (a crash). Native Windows stays closed.
 */
export function offlineInstanceAllows(policy, env = process.env, { platform = process.platform } = {}) {
  if (platform === "win32") return false;
  if (!validInstance(policy?.instance)) return false;
  const file = discoveryFilePath(env, platform);
  if (!file) return false;
  let text;
  try {
    if (!isPrivateOwnedEntry(file, platform)) return false;
    text = readOwnedFile(file, { privateOnly: true, platform });
  } catch (error) {
    return error?.code === "ENOENT";
  }
  let document;
  try {
    document = JSON.parse(text);
  } catch {
    return false;
  }
  if (!document || typeof document !== "object") return false;
  return sameInstance(document, policy.instance);
}

/** This session's local Offline note file, beside `client.json`. */
export function offlineNoteFile(harness, sessionId, env = process.env, { platform = process.platform } = {}) {
  if (typeof sessionId !== "string" || sessionId === "") return "";
  const dir = sessionModeDir(env, platform);
  if (!dir) return "";
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  const digest = createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32);
  return join(dir, SESSION_MODE_LOCAL_DIR, `${harness}-${digest}.json`);
}

function validOfflineNote(note, harness, sessionId, policy, nowMs) {
  if (!note || typeof note !== "object") return false;
  if (note.version !== OFFLINE_NOTE_VERSION) return false;
  if (note.harness !== harness || note.session_id !== sessionId) return false;
  if (note.mode !== "offline") return false;
  if (note.kind !== "refused" && note.kind !== "connect_timeout") return false;
  const created = note.created_at;
  const expires = note.expires_at;
  if (!Number.isSafeInteger(created) || !Number.isSafeInteger(expires)) return false;
  if (created * 1000 > nowMs + OFFLINE_NOTE_FUTURE_SKEW_SECS * 1000) return false;
  if (expires <= created) return false;
  if (expires * 1000 <= nowMs) return false;
  if (expires - created > Math.min(policy.max_duration_secs, OFFLINE_NOTE_MAX_SECS)) return false;
  if (note.policy_key !== policy.public_key) return false;
  return sameInstance(note.instance, policy.instance);
}

/**
 * A note read the strict way: a regular file opened with O_NOFOLLOW, owned by
 * this user, mode exactly 0600, at most 4096 bytes, strict JSON with exactly
 * the note fields (and exactly `{pid, started_at}` in `instance`). Anything
 * else is undefined, so the caller stays fail-closed.
 */
function readOfflineNoteFile(file, platform) {
  let fd;
  try {
    fd = openSync(file, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0));
  } catch {
    return undefined;
  }
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile()) return undefined;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) return undefined;
      if ((stat.mode & 0o777) !== 0o600) return undefined;
    }
    if (stat.size > OFFLINE_NOTE_MAX_BYTES) return undefined;
    const buffer = Buffer.alloc(Math.max(stat.size, 1));
    const length = readSync(fd, buffer, 0, buffer.length, 0);
    const note = JSON.parse(buffer.subarray(0, length).toString("utf8"));
    if (!note || typeof note !== "object" || Array.isArray(note)) return undefined;
    const keys = Object.keys(note);
    if (keys.length !== OFFLINE_NOTE_FIELDS.size) return undefined;
    for (const key of keys) if (!OFFLINE_NOTE_FIELDS.has(key)) return undefined;
    const instance = note.instance;
    if (!instance || typeof instance !== "object" || Array.isArray(instance)) return undefined;
    if (Object.keys(instance).length !== 2) return undefined;
    if (!Object.hasOwn(instance, "pid") || !Object.hasOwn(instance, "started_at")) return undefined;
    return note;
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

/**
 * An unsigned local Offline note that still covers this session, if the
 * policy turns the feature on and every rule in the design holds. Used only
 * after a PreToolUse request failed with an unreachableKind.
 */
export function allowOfflineNote(harness, sessionId, env = process.env, { now = Date.now(), platform = process.platform } = {}) {
  // Native Windows has no owner/mode checks for the note yet: stay closed.
  if (platform === "win32") return undefined;
  if (hasOwnerModeEnrollment(harness, sessionId, env, { now, platform })) return undefined;
  try {
    const policy = readOfflinePolicy(env, { platform });
    if (!policy) return undefined;
    if (!offlineInstanceAllows(policy, env, { platform })) return undefined;
    const file = offlineNoteFile(harness, sessionId, env, { platform });
    if (!file) return undefined;
    const note = readOfflineNoteFile(file, platform);
    if (!validOfflineNote(note, harness, sessionId, policy, now)) return undefined;
    return { expiresAt: note.expires_at, note };
  } catch {
    return undefined;
  }
}

/**
 * Write this session's local Offline note. The folder must already exist as a
 * private real directory; this never creates it. An EEXIST file that is not a
 * valid note for this session and instance is replaced once. Returns
 * `{written, note}`, `{already, expiresAt}` or `{refused}`.
 */
export function writeOfflineNote(
  harness,
  sessionId,
  policy,
  { kind, durationSecs, env = process.env, now = Date.now(), platform = process.platform } = {},
) {
  // Native Windows has no owner/mode checks for the folder/note yet: stay closed.
  if (platform === "win32") return { refused: true };
  if (!Number.isSafeInteger(durationSecs) || durationSecs <= 0) return { refused: true };
  try {
    const file = offlineNoteFile(harness, sessionId, env, { platform });
    if (!file) return { refused: true };
    const dir = path.dirname(file);
    try {
      lstatSync(dir);
    } catch {
      return { refused: true };
    }
    if (!isPrivateOwnedEntry(dir, platform, { directory: true })) return { refused: true };
    const created = Math.floor(now / 1000);
    const cap = Math.min(policy.max_duration_secs, OFFLINE_NOTE_MAX_SECS);
    const expires = created + Math.min(durationSecs, cap);
    const note = {
      version: OFFLINE_NOTE_VERSION,
      harness,
      session_id: sessionId,
      mode: "offline",
      created_at: created,
      expires_at: expires,
      policy_key: policy.public_key,
      instance: { pid: policy.instance.pid, started_at: policy.instance.started_at },
      kind,
    };
    const flags =
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);
    const attempt = () => {
      let fd;
      try {
        fd = openSync(file, flags, 0o600);
        writeSync(fd, JSON.stringify(note));
      } catch (error) {
        if (fd !== undefined) {
          try {
            closeSync(fd);
          } catch {
            // Best effort: the original failure is what matters.
          }
          try {
            unlinkSync(file);
          } catch {
            // Best effort: leave any partial file for the next attempt's EEXIST path.
          }
        }
        throw error;
      }
      closeSync(fd);
    };
    try {
      attempt();
      return { written: true, note };
    } catch (error) {
      if (error?.code !== "EEXIST") return { refused: true };
    }
    let stat;
    try {
      stat = lstatSync(file);
    } catch {
      return { refused: true };
    }
    if (stat.isSymbolicLink() || !stat.isFile()) return { refused: true };
    const existing = readOfflineNoteFile(file, platform);
    if (existing !== undefined && validOfflineNote(existing, harness, sessionId, policy, now)) {
      return { already: true, expiresAt: existing.expires_at };
    }
    try {
      unlinkSync(file);
    } catch {
      return { refused: true };
    }
    try {
      attempt();
      return { written: true, note };
    } catch {
      return { refused: true };
    }
  } catch {
    return { refused: true };
  }
}

/**
 * The proxy answers again: remove this session's local Offline note and tell
 * the proxy once. Informational only; every failure is ignored, and the
 * caller's tool call never depends on the report.
 */
export async function endOfflineNote(
  harness,
  sessionId,
  settings,
  options = {},
) {
  const { env = process.env, now = Date.now(), platform = process.platform } = options;
  const locallyOffline = () => effectiveOfflineMode(harness, sessionId, env,
    { platform, ...(options.now === undefined ? {} : { now }) });
  try {
    if (locallyOffline()) return;
    const file = offlineNoteFile(harness, sessionId, env, { platform });
    if (!file) return;
    const note = readOfflineNoteFile(file, platform);
    // The proxy answered: the stale file at this session's note path goes,
    // valid or not. A link or a directory there is left alone.
    let stat;
    try {
      stat = lstatSync(file);
    } catch {
      return;
    }
    if (stat.isSymbolicLink() || !stat.isFile()) return;
    try {
      if (locallyOffline()) return;
      unlinkSync(file);
    } catch {
      return;
    }
    if (!note || note.harness !== harness || note.session_id !== sessionId || note.mode !== "offline") return;
    try {
      if (locallyOffline()) return;
      const target = prepareRequest(settings, "/v1/hooks/session-mode/local-report", { control: true });
      const apiKey = await obtainClientKey(settings, { refresh: false, cacheOnly: true, target });
      if (apiKey === null) return;
      if (locallyOffline()) return;
      await request("POST", target, {
        body: {
          client: harness,
          session_id: sessionId,
          origin: "unsigned_local",
          created_at: note.created_at,
          expires_at: note.expires_at,
          ended_at: Math.floor(now / 1000),
          kind: note.kind,
        },
        apiKey,
        timeoutMs: LOCAL_REPORT_HTTP_TIMEOUT_MS,
      });
    } catch {
      // Best effort: the note is already gone and the call proceeds.
    }
  } catch {
    // Best effort.
  }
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
 * Read the proxy's discovery file. Returns {baseUrl, clientKey} for a valid
 * file whose proxy process is running, otherwise {note} explaining why it was
 * ignored (missing files are not noteworthy and return {}).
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
  if (!document || typeof document !== "object" || document.version !== 1) {
    return { note: `discovery file ${file} ignored: unsupported version` };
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
  const clientKey = document.client_key && typeof document.client_key === "object" ? document.client_key : { kind: "none" };
  const discovery = { file, baseUrl: normalizeBaseUrl(document.base_url), clientKey };
  DISCOVERY_RAW.set(discovery, document.base_url);
  return discovery;
}

/** The listener address packaged in defaults.json, if any. */
export function packagedDefaultBaseUrl(hooksDir = HOOKS_DIR) {
  try {
    const value = JSON.parse(readFileSync(path.join(hooksDir, "defaults.json"), "utf8"))?.proxy_url;
    return typeof value === "string" && isHttpUrl(value) ? value : "";
  } catch {
    return "";
  }
}

function discoveryKeySource(discovery, platform, control = false) {
  const key = discovery.clientKey;
  switch (key?.kind) {
    case "file": {
      if (typeof key.path !== "string" || key.path === "") {
        return { kind: "error", reason: "the proxy's discovery file names no key file" };
      }
      try {
        const value = firstNonEmpty(readOwnedFile(key.path, { privateOnly: true, platform }).split(/\r?\n/)[0]);
        if (!value) return { kind: "error", reason: "the proxy's client key file is empty" };
        return { kind: "static", value, origin: "discovery" };
      } catch (error) {
        return { kind: "error", reason: `the proxy's client key file could not be read (${error.code ?? error.message})` };
      }
    }
    case "inline":
      return typeof key.value === "string" && key.value.trim() !== ""
        ? { kind: "static", value: key.value.trim(), origin: "discovery" }
        : control ? { kind: "error", reason: "the discovery credential is unavailable" } : { kind: "none" };
    case "unavailable":
      if (control) return { kind: "error", reason: "the discovery credential is unavailable" };
      return {
        kind: "none",
        hint: "the proxy reads its client key from an environment variable; set client_api_key or client_key_helper",
      };
    default:
      return { kind: "none" };
  }
}

function helperTtlSeconds(raw) {
  const text = firstNonEmpty(raw);
  if (text === "") return DEFAULT_KEY_HELPER_TTL_SECONDS;
  const value = Number(text);
  if (!Number.isFinite(value) || value < 0) return DEFAULT_KEY_HELPER_TTL_SECONDS;
  return Math.min(Math.floor(value), 86_400);
}

/**
 * Resolve settings.
 *
 * Address: MODELWARDEN_BASE_URL, then the plugin's proxy_url option, then the
 * running proxy's discovery file, then the packaged defaults.json, then the
 * built-in local address.
 *
 * Key: MODELWARDEN_CLIENT_API_KEY, then the client_api_key option, then the
 * client_key_helper command, then the discovery file's key (only when the
 * address also came from that discovery file), otherwise none.
 */
function resolveSettingsSnapshot(env, { platform = process.platform, isAlive, hooksDir, control = false } = {}) {
  const failOpen = TRUE_VALUES.has(firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_FAIL_OPEN).toLowerCase());
  const sendContext = !FALSE_VALUES.has(firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_SEND_CONTEXT).toLowerCase());
  const sendHostIdentity = !FALSE_VALUES.has(firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_SEND_HOST_IDENTITY).toLowerCase());
  const discovery = readDiscovery(env, { platform, isAlive });
  const notes = discovery.note ? [discovery.note] : [];

  let baseUrl;
  let addressSource;
  let rawBaseUrl;
  const explicitUrl = firstNonEmpty(env.MODELWARDEN_BASE_URL);
  const optionUrl = firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_PROXY_URL);
  const packagedUrl = control ? "" : packagedDefaultBaseUrl(hooksDir);
  if (explicitUrl) {
    [baseUrl, addressSource] = [normalizeBaseUrl(explicitUrl), "MODELWARDEN_BASE_URL"];
    rawBaseUrl = explicitUrl;
  } else if (optionUrl) {
    [baseUrl, addressSource] = [normalizeBaseUrl(optionUrl), "plugin option proxy_url"];
    rawBaseUrl = optionUrl;
  } else if (discovery.baseUrl) {
    [baseUrl, addressSource] = [discovery.baseUrl, "discovery file"];
    rawBaseUrl = DISCOVERY_RAW.get(discovery) ?? discovery.baseUrl;
  } else if (packagedUrl) {
    [baseUrl, addressSource] = [normalizeBaseUrl(packagedUrl), "packaged default"];
    rawBaseUrl = packagedUrl;
  } else {
    if (control) throw new Error("session control needs an explicit address or current discovery");
    [baseUrl, addressSource] = [DEFAULT_BASE_URL, "built-in default"];
    rawBaseUrl = DEFAULT_BASE_URL;
  }
  if (control && !isHttpUrl(baseUrl)) throw new Error("the session control address is unsupported");

  let keySource;
  const explicitKey = firstNonEmpty(env.MODELWARDEN_CLIENT_API_KEY);
  const optionKey = firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_CLIENT_API_KEY);
  const helper = firstNonEmpty(env.CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER);
  if (explicitKey) {
    keySource = { kind: "static", value: explicitKey, origin: "MODELWARDEN_CLIENT_API_KEY" };
  } else if (optionKey) {
    keySource = { kind: "static", value: optionKey, origin: "plugin option client_api_key" };
  } else if (helper) {
    keySource = {
      kind: "helper",
      command: helper,
      ttlSeconds: helperTtlSeconds(env.CLAUDE_PLUGIN_OPTION_CLIENT_KEY_HELPER_TTL_SECONDS),
      cacheDir: firstNonEmpty(env.CLAUDE_PLUGIN_DATA),
    };
  } else if (discovery.baseUrl && discovery.baseUrl === baseUrl) {
    keySource = discoveryKeySource(discovery, platform, control);
  } else {
    keySource = { kind: "none" };
  }
  const settings = { baseUrl, addressSource, failOpen, sendContext, sendHostIdentity, keySource, notes };
  SNAPSHOT_DETAILS.set(settings, { rawBaseUrl,
    source: addressSource === "MODELWARDEN_BASE_URL" || addressSource === "plugin option proxy_url"
      ? "explicit" : addressSource === "discovery file" ? "discovery"
        : addressSource === "packaged default" ? "packaged" : "built-in" });
  return settings;
}

export function resolveSettings(env, options = {}) {
  const settings = resolveSettingsSnapshot(env, options);
  SETTINGS_META.set(settings, { env, options: { ...options }, baseUrl: settings.baseUrl });
  return settings;
}

export class DestinationError extends Error {
  constructor(reason = "unproven_local_destination") {
    super("ModelWarden destination refused: choose an explicit proxy address or current discovery.");
    this.name = "DestinationError";
    this.code = "MW_DESTINATION_REFUSED";
    this.reason = reason;
  }
}

export function isDestinationError(error) {
  return error?.code === "MW_DESTINATION_REFUSED";
}

/** Diagnostics identify the listener, never URL credentials, paths or query. */
export function displayProxyAddress(settings) {
  try {
    const url = new URL(SETTINGS_META.get(settings)?.baseUrl ?? settings.baseUrl);
    const value = `${url.protocol}//${url.hostname}${url.port ? `:${url.port}` : ""}`;
    const key = settings.keySource?.kind === "static" ? settings.keySource.value : "";
    return key && value.includes(key) ? "the configured proxy" : value;
  } catch { return "the configured proxy"; }
}

function currentSettings(settings) {
  const meta = SETTINGS_META.get(settings);
  if (!meta || settings.baseUrl !== meta.baseUrl) throw new DestinationError("untrusted_settings");
  let fresh;
  try { fresh = resolveSettingsSnapshot(meta.env, meta.options); }
  catch { throw new DestinationError("address_unavailable"); }
  // A long-lived hold or retry can lose discovery or select another listener.
  // Never repoint an existing call or retain yesterday's discovery authority.
  if (fresh.baseUrl !== meta.baseUrl) throw new DestinationError("address_changed");
  return { meta, fresh, details: SNAPSHOT_DETAILS.get(fresh) };
}

function authorizePlan(plan, credential = false) {
  if (!plan || plan.url.href !== plan.href) throw new DestinationError("untrusted_request");
  if (!DESTINATION_GUARD_ACTIVE) return plan.settings;
  const { fresh, details } = currentSettings(plan.settings);
  const destination = inspectDestination(details.rawBaseUrl, plan.url);
  // Node derives Basic auth from nonempty URL userinfo when no bearer header
  // is set. Such a URL is credential-bearing even with keySource "none".
  const urlCredential = plan.url.username !== "" || plan.url.password !== "";
  const result = destinationPolicy({
    raw: details.rawBaseUrl, destination, source: details.source,
    credential: credential || plan.credential || urlCredential || fresh.keySource.kind !== "none",
    discovery: details.source === "discovery" ? details.rawBaseUrl : null,
    discoveryCurrent: details.source === "discovery",
    control: plan.control,
  });
  if (!result.allow) throw new DestinationError(result.reason);
  // Keep diagnostics and the 401-helper branch aligned with this operation's
  // snapshot. These public labels themselves never supply authority.
  plan.settings.addressSource = fresh.addressSource;
  plan.settings.keySource = fresh.keySource;
  plan.settings.notes = fresh.notes;
  return fresh;
}

/** Admit BEFORE constructing a call body, reading context or invoking a key
 * helper. The same parsed final URL object is kept private through transport.
 */
export function prepareRequest(settings, apiPath, { control = false, credential = false } = {}) {
  const meta = SETTINGS_META.get(settings);
  if (!meta || typeof apiPath !== "string" || (apiPath !== "" && !apiPath.startsWith("/"))
      || /[?#\\]/.test(apiPath)) throw new DestinationError("untrusted_request");
  let url;
  try { url = new URL(meta.baseUrl); }
  catch { throw new DestinationError("invalid_destination"); }
  // Retain the established string-append routing semantics, including an
  // admitted explicit query/fragment. Comparison never rewrites a saved base.
  if (apiPath !== "") {
    if (meta.baseUrl.includes("#")) url.hash = `${url.hash.slice(1)}${apiPath}`;
    else if (meta.baseUrl.includes("?")) url.search = `${url.search.slice(1)}${apiPath}`;
    else url.pathname = `${url.pathname.replace(/\/$/, "")}${apiPath}`;
  }
  const plan = { settings, url, href: url.href, credential: Boolean(credential),
    control: Boolean(control || meta.options.control) };
  authorizePlan(plan);
  const request = Object.freeze({});
  REQUEST_PLANS.set(request, plan);
  return request;
}

function suppliedCredential(options) {
  // Do not evaluate a getter before admission. Undefined/empty bearer values
  // remain genuinely keyless; an accessor or unknown prototype is not proof.
  try {
    let object = options;
    for (let depth = 0; object && depth < 16; depth += 1, object = Object.getPrototypeOf(object)) {
      const descriptor = Object.getOwnPropertyDescriptor(object, "apiKey");
      if (descriptor) return Boolean(descriptor.get)
        || descriptor.value !== undefined && descriptor.value !== null && descriptor.value !== "";
    }
    return object !== null && object !== undefined;
  } catch { return true; }
}

/**
 * The machine and project a tool call comes from, for audit log display
 * (display only; never a verdict input). `host` is this machine's name as
 * the OS reports it; `project_dir` is Claude Code's project root,
 * CLAUDE_PROJECT_DIR. That variable is the only environment value read here.
 * A missing, failing or empty value is left out, and the call is checked
 * either way. send_host_identity off sends neither.
 */
export function hostIdentity(env, { hostname = () => os.hostname() } = {}) {
  const identity = {};
  try {
    const host = firstNonEmpty(hostname());
    if (host) identity.host = host;
  } catch {
    // No host name: the call is still checked, just without one.
  }
  const projectDir = firstNonEmpty(env.CLAUDE_PROJECT_DIR);
  if (projectDir) identity.project_dir = projectDir;
  return identity;
}

function helperFingerprint(command) {
  return createHash("sha256").update(command, "utf8").digest("hex");
}

function readHelperCache(keySource, now) {
  if (!keySource.cacheDir || keySource.ttlSeconds === 0) return "";
  try {
    const cached = JSON.parse(readOwnedFile(path.join(keySource.cacheDir, KEY_CACHE_FILE), { privateOnly: true }));
    if (
      cached?.helper === helperFingerprint(keySource.command) &&
      typeof cached.token === "string" &&
      cached.token !== "" &&
      Number.isFinite(cached.expires_at) &&
      cached.expires_at > now
    ) {
      return cached.token;
    }
  } catch {
    // Missing, foreign or corrupt caches are ignored and replaced.
  }
  return "";
}

function writeHelperCache(keySource, token, now) {
  if (!keySource.cacheDir || keySource.ttlSeconds === 0) return;
  const file = path.join(keySource.cacheDir, KEY_CACHE_FILE);
  const temporary = `${file}.${process.pid}.tmp`;
  try {
    mkdirSync(keySource.cacheDir, { recursive: true, mode: 0o700 });
    const body = JSON.stringify({
      helper: helperFingerprint(keySource.command),
      token,
      expires_at: now + keySource.ttlSeconds * 1000,
    });
    writeFileSync(temporary, body, { mode: 0o600, flag: "wx" });
    renameSync(temporary, file);
  } catch (error) {
    rmSync(temporary, { force: true });
    log(`could not cache the helper's client key (${error.code ?? error.message}); the helper runs on every call`);
  }
}

/** Remove a cached helper token (after the proxy rejected it). */
export function dropHelperCache(keySource) {
  if (keySource?.kind !== "helper" || !keySource.cacheDir) return;
  rmSync(path.join(keySource.cacheDir, KEY_CACHE_FILE), { force: true });
}

/** Run the key helper once. Resolves the first non-empty stdout line. */
export function runKeyHelper(command, { timeoutMs = KEY_HELPER_TIMEOUT_MS, env = process.env, platform = process.platform } = {}) {
  return new Promise((resolve, reject) => {
    const [shell, args] =
      platform === "win32"
        ? [env.ComSpec || "cmd.exe", ["/d", "/s", "/c", command]]
        : ["/bin/sh", ["-c", command]];
    let child;
    try {
      child = spawn(shell, args, { env, stdio: ["ignore", "pipe", "ignore"], windowsHide: true });
    } catch (error) {
      reject(new Error(`client key helper could not start (${error.code ?? error.message})`));
      return;
    }
    let stdout = "";
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      finish(new Error(`client key helper did not finish within ${timeoutMs} ms`));
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      if (stdout.length > MAX_HELPER_OUTPUT_BYTES) {
        child.kill("SIGKILL");
        finish(new Error("client key helper printed too much output"));
      }
    });
    child.on("error", (error) => finish(new Error(`client key helper could not start (${error.code ?? error.message})`)));
    child.on("close", (code, signal) => {
      if (code !== 0) {
        finish(new Error(`client key helper exited with ${signal ?? `status ${code}`}`));
        return;
      }
      const token = stdout.split(/\r?\n/).map((line) => line.trim()).find((line) => line !== "");
      if (!token) finish(new Error("client key helper printed no key"));
      else if (/[\u0000-\u001f\u007f]/.test(token)) finish(new Error("client key helper printed an invalid key"));
      else finish(null, token);
    });
  });
}

/**
 * The client key to send, or "" for none. Helper keys are cached for their
 * TTL; `refresh` skips the cache. Throws with a key-free reason on failure.
 */
export async function obtainClientKey(settings, { refresh = false, cacheOnly = false, now = Date.now(), runHelper = runKeyHelper, target } = {}) {
  const admitted = target ?? prepareRequest(settings, "");
  const plan = REQUEST_PLANS.get(admitted);
  if (!plan || plan.settings !== settings) throw new DestinationError("credential_target_mismatch");
  const source = authorizePlan(plan).keySource;
  switch (source.kind) {
    case "static":
      return source.value;
    case "error":
      throw new Error(source.reason);
    case "helper": {
      if (refresh) dropHelperCache(source);
      if (!refresh) {
        const cached = readHelperCache(source, now);
        if (cached) return cached;
      }
      // Informational callers (the outcome report) must never wait on the
      // helper: without a cached token they skip the request instead.
      if (cacheOnly) return null;
      const token = await runHelper(source.command);
      writeHelperCache(source, token, now);
      return token;
    }
    default:
      return "";
  }
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export const CORRELATION_HEADER_MAX_CHARS = 128;
const CORRELATION_ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const CORRELATION_SECRET_ENV_NAME =
  /(?:^|_)(?:API_?KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_?KEY|CREDENTIAL|AUTH|COOKIE|BEARER)(?:$|_)/i;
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
  if (error.code === "MW_DESTINATION_REFUSED") return false;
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

/**
 * Whether a request failure means the proxy could not be reached: the socket
 * never connected and was refused (`refused`), or the timeout fired before the
 * socket connected to a known address (`connect_timeout`). Every other failure -
 * any HTTP status, a bad/partial reply, a timeout or reset after connecting, a
 * DNS error or a lookup that never answered - is undefined, so it never opens
 * the local Offline path.
 */
export function unreachableKind(error) {
  if (!error || typeof error !== "object") return undefined;
  if (error.code === "ECONNREFUSED") return "refused";
  if (error.mwConnectTimeout === true) return "connect_timeout";
  return undefined;
}

/**
 * One HTTP request with a hard deadline. Resolves {status, body}. `lookup`
 * replaces the DNS lookup for trusted in-process callers (the test fixtures);
 * no hook event or plugin setting supplies that function.
 */
export function request(method, admitted, options = {}) {
  return new Promise((resolve, reject) => {
    const plan = REQUEST_PLANS.get(admitted);
    try {
      authorizePlan(plan, suppliedCredential(options));
    } catch (error) {
      reject(error);
      return;
    }
    const target = plan.url;
    const { body, apiKey, timeoutMs: configuredTimeoutMs, lookup, headers: extraHeaders } = options;
    const timeoutMs = Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
      ? configuredTimeoutMs : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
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
    let connected = false;
    let responseReceived = false;
    // A timeout counts as "before connect" only once the address is known: a
    // lookup that never answers is a DNS failure, not an unreachable proxy.
    let addressed = isIP(target.hostname.replace(/^\[(.*)\]$/, "$1")) !== 0;
    let settled = false;
    let deadlineTimer;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      if (error && typeof error === "object") {
        try {
          error.mwConnected = connected;
          error.mwResponseReceived = responseReceived;
        } catch {
          // A frozen error still fails the request; classification stays unknown.
        }
      }
      reject(error);
    };
    const finish = (value) => {
      if (settled) return;
      settled = true;
      clearTimeout(deadlineTimer);
      resolve(value);
    };
    const transportOptions = { method, headers };
    if (lookup) transportOptions.lookup = lookup;
    if (DESTINATION_GUARD_ACTIVE) {
      // A dedicated agent has no ambient proxy authority. The explicit empty
      // proxyEnv also covers Node versions with NODE_USE_ENV_PROXY support.
      transportOptions.agent = new transport.Agent({ keepAlive: false, proxyEnv: {} });
    }
    const req = transport.request(target, transportOptions, (res) => {
      connected = true;
      responseReceived = true;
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
      res.on("end", () =>
        finish({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
      );
      res.on("error", fail);
    });
    req.on("socket", (socket) => {
      if (socket.connecting === false) {
        connected = true;
        return;
      }
      socket.once("lookup", (error) => {
        if (!error) addressed = true;
      });
      socket.once("connect", () => {
        connected = true;
      });
    });
    const expire = () => {
      if (settled) return;
      const error = new Error(`no answer within ${timeoutMs} ms`);
      if (!connected && addressed) error.mwConnectTimeout = true;
      req.destroy(error);
      fail(error);
    };
    req.setTimeout(timeoutMs, expire);
    // Socket inactivity timeouts begin too late for a stalled DNS lookup or
    // an unconnected socket. Keep the caller's total HTTP budget independent.
    deadlineTimer = setTimeout(expire, timeoutMs);
    req.on("error", fail);
    if (payload) req.write(payload);
    req.end();
  });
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
  const ruleId = label(verdict?.rule_id) ?? label(verdict?.details?.rule_id);
  const rawCode = label(verdict?.code) ?? label(verdict?.details?.code);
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
 * The part of a verdict's optional `details` object worth showing in the
 * confirmation dialog: the rule, the Judge's call and reasoning, and a link to
 * the audit event. Every field is validated again here (the proxy bounds and
 * redacts them, but this process shows them to the user); anything malformed is
 * ignored. Returns { summary, link } with undefined parts when absent.
 */
export function explainDetails(details, baseUrl) {
  if (!details || typeof details !== "object") return { summary: undefined, link: undefined };
  const label = (value) => (typeof value === "string" && DETAIL_LABEL.test(value) ? value : undefined);
  const heuristic = label(details.heuristic);
  const action = label(details.judge_action);
  const risk = label(details.judge_risk);
  const reasoning =
    typeof details.reasoning === "string" ? boundedReason(details.reasoning, 300) : "";
  const parts = [];
  if (heuristic) parts.push(heuristic);
  if (action) {
    parts.push(`Judge ${action}${risk ? ` (${risk})` : ""}${reasoning ? `: ${reasoning}` : ""}`);
  }
  let link;
  if (typeof details.audit_url === "string" && AUDIT_URL_PATTERN.test(details.audit_url)) {
    try {
      const url = new URL(baseUrl);
      if (["http:", "https:"].includes(url.protocol)) {
        // Keep the gateway prefix, but never display URL userinfo or the
        // base URL's query/fragment alongside a verdict.
        link = `${url.origin}${url.pathname.replace(/\/+$/, "")}${details.audit_url}`;
      }
    } catch { /* A malformed display address cannot produce an audit link. */ }
  }
  return { summary: parts.length > 0 ? parts.join("; ") : undefined, link };
}

/**
 * The text with every lone surrogate replaced by U+FFFD. A transcript can
 * already hold one, and the proxy refuses a request body with one (its JSON
 * parser rejects an unpaired `\uD83D`), which would block the call.
 */
export function wellFormed(text) {
  const value = String(text);
  // String.prototype.toWellFormed needs Node 20; the pattern covers older hosts.
  return typeof value.toWellFormed === "function"
    ? value.toWellFormed()
    : value.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "�");
}

/**
 * At most `limit` UTF-16 units of well-formed `text`, never ending inside a
 * surrogate pair (an emoji at the cut), followed by `marker` when cut.
 */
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

export function writeJson(value) {
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

export function log(message) {
  process.stderr.write(`[modelwarden] ${message}\n`);
}

// Every context string passes through here, whole, so the context the proxy
// reads is always well-formed (a split surrogate pair would break UTF-8 parsing).
function whole(text) {
  return wellFormed(text);
}

/**
 * `[tool call …]` and `[tool result …]` records are rendered by this reader
 * only. The judge is told so, and the same prefix inside any rendered text
 * (user or assistant text, tool inputs) becomes `[text, not a record: tool
 * call …`, so a message cannot imitate a record. Matching runs on the text's
 * skeleton (as the proxy's guard does): compatibility forms decomposed,
 * accents and invisible characters dropped, lowercased, look-alike letters,
 * dashes and brackets mapped. A backslash escape (`\[tool call`, as the Codex
 * plugin sends) is marked the same way: the judge model read it as a record.
 */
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

/** The skeleton of `text`, with each skeleton code unit's original span. */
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

/** Mark record prefixes as text; idempotent (a marked prefix no longer
 *  matches). */
export function escapeRecords(text) {
  const source = String(text);
  // Pure printable ASCII + tab/CR/LF without `[` or `\` maps identically in
  // recordSkeleton and can never start a `[tool call`/`[tool result` marker.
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

/** Sent with the context: this plugin rendered the records and escaped any
 *  imitation, so the proxy keeps the records (it escapes all other contexts). */
export const CONTEXT_RECORDS_MARK = "escaped-v2";

/**
 * The declaration that this context carries the user's LATEST requests, not
 * only the first words of the conversation. The proxy marks the newest user
 * request only for a context that says so; a context that may have dropped
 * the newest request gets no marker, rather than one pointing at an old
 * request (judge event 142f405c, 2026-10-21).
 */
export const CONTEXT_LATEST_REQUESTS_MARK = "1";

const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,120}$/;

function recordName(name) {
  return typeof name === "string" && TOOL_NAME.test(name) ? name : "tool";
}

/** Text of one transcript message: user/assistant text and tool-call records,
 *  each with its whole input. Tool results are never included as content (the user's answers to
 *  AskUserQuestion are added separately, as a user message): they hold command
 *  output and file contents, which ModelWarden reads itself under its own file
 *  policy. A result only adds a content-free `[tool result NAME: ok|error]`
 *  marker to its call's record (see parseTranscriptLines). */
function transcriptMessageText(content) {
  if (typeof content === "string") return escapeRecords(content);
  if (!Array.isArray(content)) return "";
  const parts = [];
  // Consecutive text blocks are escaped once, joined: a prefix split across
  // two blocks ("…[tool" + "call …") is whole only in the join. Record lines go only between runs.
  let run = [];
  const flush = () => {
    if (run.length > 0) parts.push(escapeRecords(run.join("\n")));
    run = [];
  };
  for (const block of content) {
    if (block?.type === "text" && typeof block.text === "string") {
      run.push(block.text);
    } else if (block?.type === "tool_use" && typeof block.name === "string") {
      flush();
      const input = escapeRecords(JSON.stringify(block.input ?? {}));
      parts.push(`[tool call ${recordName(block.name)}: ${input}]`);
    }
  }
  flush();
  return parts.join("\n");
}

/** A transcript held either as an open file or as an in-memory buffer. */
function fileSource(fd) {
  const { size } = fstatSync(fd);
  return {
    size,
    tail(bytes) {
      const length = Math.min(size, bytes);
      const buffer = Buffer.alloc(length);
      readSync(fd, buffer, 0, length, size - length);
      return buffer;
    },
    head(bytes) {
      const length = Math.min(size, bytes);
      const buffer = Buffer.alloc(length);
      readSync(fd, buffer, 0, length, 0);
      return buffer;
    },
    range(start, end) {
      const from = Math.max(0, Math.min(size, start));
      const to = Math.max(from, Math.min(size, end));
      const buffer = Buffer.alloc(to - from);
      if (to > from) readSync(fd, buffer, 0, to - from, from);
      return buffer;
    },
  };
}

function bufferSource(buffer) {
  return {
    size: buffer.length,
    tail(bytes) {
      return buffer.subarray(Math.max(0, buffer.length - bytes));
    },
    head(bytes) {
      return buffer.subarray(0, Math.min(buffer.length, bytes));
    },
    range(start, end) {
      const from = Math.max(0, Math.min(buffer.length, start));
      const to = Math.max(from, Math.min(buffer.length, end));
      return buffer.subarray(from, to);
    },
  };
}

/** The complete lines at the start of a source, the partial last one dropped. */
function headLines(source, bytes) {
  const lines = source.head(bytes).toString("utf8").split("\n");
  if (bytes < source.size) lines.pop();
  return lines;
}

function bufferTailLines(buffer, truncated) {
  const lines = buffer.toString("utf8").split("\n");
  if (truncated) lines.shift(); // first line is partial
  return lines;
}

function tailLines(source, bytes) {
  return bufferTailLines(source.tail(bytes), bytes < source.size);
}

function olderLinesBeforeTail(source, tailBytes, scanBytes, tailBuf) {
  if (source.size <= tailBytes || scanBytes <= tailBytes) return [];
  const tailStart = source.size - tailBytes;
  const nl = tailBuf.indexOf(0x0a);
  const olderEnd = nl >= 0 ? tailStart + nl : source.size;
  const scanStart = Math.max(0, source.size - scanBytes);
  if (olderEnd <= scanStart) return [];
  const lines = source.range(scanStart, olderEnd).toString("utf8").split("\n");
  if (scanStart > 0) lines.shift(); // first line is partial
  return lines;
}

/**
 * Pre-filter older JSONL lines before JSON.parse when scanning beyond the 4 MiB
 * tail for earlier user turns. Skips bulky assistant/tool_result lines that can
 * never yield a user message or last-prompt record, while preserving every
 * AskUserQuestion call/result pair, queued_command attachment, and mixed text turn.
 */
function selectOlderUserCandidateLines(lines) {
  const kept = [];
  let sawAskUserQuestion = false;
  for (const line of lines) {
    if (line.includes("AskUserQuestion")) {
      sawAskUserQuestion = true;
      kept.push(line);
      continue;
    }
    if (line.includes("last-prompt") || line.includes("queued_command")) {
      kept.push(line);
      continue;
    }
    if (!line.includes('"user"')) continue;
    // Match the structured block marker (`"type":"tool_result"`), never the
    // bare word `tool_result`, because a user's string prompt mentioning
    // `tool_result` has escaped quotes in JSON and must never be dropped
    // before `JSON.parse`.
    if (
      !line.includes('"type":"tool_result"') ||
      sawAskUserQuestion ||
      line.includes('"text"') ||
      line.includes('"answers"')
    ) {
      kept.push(line);
    }
  }
  return kept;
}

/** Claude Code-generated user entries: command output, notices, notifications. */
const GENERATED_USER_TAGS = new Set([
  "local-command-stdout",
  "local-command-stderr",
  "local-command-caveat",
  "bash-stdout",
  "bash-stderr",
  "task-notification",
  "system-reminder",
  // Another session's message: never the user's words (the queued and
  // enqueue paths already exclude it by origin and leading tag).
  "cross-session-message",
]);

/** A tag that opens a user entry; generated tags may carry attributes. */
const LEADING_TAG = /^\s*<([a-z][a-z-]*)(?:\s[^>]*)?>/;

function tagValue(text, tag) {
  const match = text.match(new RegExp(`<${tag}>([\\s\\S]*?)</${tag}>`));
  return match ? match[1].trim() : "";
}

/**
 * What the user actually authored in a user transcript entry. Slash commands
 * and `!` shell commands become short summaries of what was typed; their
 * output and other Claude Code-generated entries are dropped (null), because
 * the plugin never sends command or tool output.
 */
function userAuthoredText(text) {
  // Claude Code can put generated blocks in front of the user's words in one
  // entry (the instruction files and memory index re-read at a session's
  // resume, task notifications). Those blocks are dropped one by one and the
  // words after them kept; an entry with nothing else is dropped (judge error
  // acdc7d42, R31: the first owner turn after a resume was lost whole).
  let rest = text;
  for (;;) {
    const tag = rest.match(LEADING_TAG)?.[1];
    if (tag === undefined) return rest;
    if (tag === "command-name") {
      const command = [tagValue(rest, "command-name"), tagValue(rest, "command-args")].filter(Boolean).join(" ");
      return command ? `[command ${command}]` : null;
    }
    if (tag === "bash-input") {
      const command = tagValue(rest, "bash-input");
      return command ? `[shell command: ${command}]` : null;
    }
    if (!GENERATED_USER_TAGS.has(tag)) return rest;
    // An unclosed generated block hides where the user's words begin.
    const close = rest.indexOf(`</${tag}>`);
    if (close < 0) return null;
    rest = rest.slice(close + tag.length + 3).trimStart();
    if (rest === "") return null;
  }
}

/**
 * Claude Code tools that only act on Claude Code itself (timers, the to-do
 * list, plan mode, tool search, questions and notifications to the user): no
 * file, process or network effect. Their calls skip ModelWarden entirely, so a
 * proxy restart or a judge never blocks them (owner decision D-d, 2026-10-12).
 * Exact names only; the agent cannot extend the list.
 */
export const HARNESS_ONLY_TOOLS = new Set([
  "AskUserQuestion",
  "CronCreate",
  "CronDelete",
  "CronList",
  "EnterPlanMode",
  "ExitPlanMode",
  "ListAgents",
  "PushNotification",
  "ReadNotifications",
  "ScheduleWakeup",
  "TaskCreate",
  "TaskGet",
  "TaskList",
  "TaskUpdate",
  "TodoWrite",
  "ToolSearch",
]);

export function isHarnessOnlyTool(name) {
  return typeof name === "string" && HARNESS_ONLY_TOOLS.has(name);
}

/**
 * The user's answers to an AskUserQuestion call, as one user message. Claude
 * Code records them in the call's result (`toolUseResult.answers`, question →
 * answer, plus optional notes); the result text is the fallback. A tool result
 * is written by Claude Code, never by the agent, and only the result of an
 * AskUserQuestion call is read this way.
 */
function questionAnswers(result, content) {
  const answers = result && typeof result === "object" ? result.answers : undefined;
  if (answers && typeof answers === "object" && !Array.isArray(answers)) {
    const notes = result.annotations && typeof result.annotations === "object" ? result.annotations : {};
    const parts = Object.entries(answers)
      .filter(([, answer]) => typeof answer === "string" && answer.trim() !== "")
      .map(([question, answer]) => {
        const note = typeof notes[question]?.notes === "string" && notes[question].notes.trim() !== ""
          ? ` (note: ${notes[question].notes.trim()})`
          : "";
        return `"${question.trim()}" = ${answer.trim()}${note}`;
      });
    if (parts.length > 0) return `[answer to the agent's question] ${escapeRecords(parts.join("; "))}`;
  }
  const text = typeof content === "string"
    ? content
    : Array.isArray(content)
      ? content.filter((block) => block?.type === "text" && typeof block.text === "string").map((block) => block.text).join("\n")
      : "";
  return text.trim() === "" ? undefined : `[answer to the agent's question] ${escapeRecords(text.trim())}`;
}

/**
 * A message the user typed while the agent was working. Claude Code records it
 * as a `queued_command` attachment (absorbed mid-turn), not as a user entry.
 * Only human-typed ones (`origin.kind` "human") are the user's words: queued
 * task notifications and other sessions' or subagents' messages are not.
 */
function queuedUserText(entry) {
  const queued = entry?.attachment;
  if (
    entry?.isSidechain === true ||
    queued?.type !== "queued_command" ||
    queued.origin?.kind !== "human" ||
    queued.isMeta === true ||
    typeof queued.prompt !== "string"
  ) {
    return undefined;
  }
  const text = userAuthoredText(escapeRecords(queued.prompt.trim()));
  return text ? `[typed while the agent was working] ${text}` : undefined;
}

/**
 * Text the user typed that Claude Code has queued but not yet shown to the
 * agent (a `queue-operation` enqueue with no dequeue, remove or popAll yet).
 * At hook time such a message exists only as the enqueue entry: its
 * `queued_command` attachment is written after delivery (plan C1b, judge
 * error 4e69059b). Enqueue entries carry no origin, so only plain text and
 * the user's own pastes count; other sessions' messages, task notifications
 * and shell-mode input start with a tag, and bare slash commands are left
 * out.
 */
function pendingUserText(content) {
  if (typeof content !== "string") return undefined;
  const trimmed = content.trim();
  if (trimmed === "" || (trimmed.startsWith("<") && !trimmed.startsWith("<pasted_content"))) return undefined;
  if (isSlashCommand(trimmed)) return undefined;
  const text = userAuthoredText(escapeRecords(trimmed));
  return text ? `[typed, not yet shown to the agent] ${text}` : undefined;
}

/**
 * A bare slash command (`/compact`, `/model opus`) is an instruction to
 * Claude Code, not words for the agent.
 */
function isSlashCommand(text) {
  return /^\/[A-Za-z][\w:-]*(\s|$)/.test(text);
}

/**
 * The text of a `last-prompt` record when it can stand for the user's
 * request. Claude Code keeps the turn's opening prompt there (or a slash
 * command such as `/compact`) and never a message typed mid-turn, so it is
 * only a last resort.
 */
function promptRecordText(prompt) {
  return prompt === undefined || isSlashCommand(prompt) || isWakeLine(prompt) || isAgentRelay(prompt)
    ? undefined
    : prompt;
}

/**
 * Conversation messages and the latest recorded user prompt in transcript
 * lines. A tool result adds `[tool result NAME: ok|error]` to the message
 * holding its call's record (results whose call is not in these lines are
 * dropped), so results never use a message slot of their own and never
 * appear as a user message. Every message is read whole.
 */
function parseTranscriptLines(lines) {
  const messages = [];
  const calls = new Map();
  // Claude Code's queue of typed messages, oldest first.
  const queue = [];
  let lastPrompt;
  for (const line of lines) {
    if (line.trim() === "") continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    // Claude Code records the user's latest prompt in `last-prompt` entries.
    if (entry?.type === "last-prompt" && typeof entry.lastPrompt === "string" && entry.lastPrompt.trim() !== "") {
      lastPrompt = whole(escapeRecords(entry.lastPrompt.trim()));
      continue;
    }
    if (entry?.type === "queue-operation") {
      if (entry.operation === "enqueue" && typeof entry.content === "string") {
        queue.push(entry.content);
      } else if (entry.operation === "dequeue") {
        queue.shift();
      } else if (entry.operation === "remove") {
        const index = queue.indexOf(entry.content);
        if (index >= 0) queue.splice(index, 1);
      } else if (entry.operation === "popAll") {
        queue.length = 0;
      }
      continue;
    }
    if (entry?.type === "attachment") {
      const typed = queuedUserText(entry);
      if (typed !== undefined) messages.push({ role: "user", content: whole(typed) });
      continue;
    }
    if ((entry?.type !== "user" && entry?.type !== "assistant") || entry.isMeta) continue;
    const role = entry.message?.role;
    if (role !== "user" && role !== "assistant") continue;
    const content = entry.message.content;
    if (role === "user" && Array.isArray(content)) {
      for (const block of content) {
        if (block?.type !== "tool_result" || typeof block.tool_use_id !== "string") continue;
        const call = calls.get(block.tool_use_id);
        if (call === undefined) continue;
        calls.delete(block.tool_use_id);
        messages[call.index].content += `\n[tool result ${call.name}: ${block.is_error === true ? "error" : "ok"}]`;
        // The user's answers in Claude Code's question dialog are the user's
        // own words, so they reach the judge as a user message.
        if (call.name === "AskUserQuestion" && block.is_error !== true) {
          const answered = questionAnswers(entry.toolUseResult, block.content);
          if (answered !== undefined) messages.push({ role: "user", content: whole(answered) });
        }
      }
    }
    let text = transcriptMessageText(content).trim();
    if (role === "user") text = userAuthoredText(text) ?? "";
    if (text === "") continue;
    messages.push({ role, content: whole(text) });
    if (role === "assistant" && Array.isArray(content)) {
      for (const block of content) {
        if (block?.type === "tool_use" && typeof block.id === "string") {
          calls.set(block.id, { index: messages.length - 1, name: recordName(block.name) });
        }
      }
    }
  }
  const pending = queue
    .map(pendingUserText)
    .filter((text) => text !== undefined)
    .map((text) => ({ role: "user", content: whole(text) }));
  return { messages, lastPrompt, pending };
}

/** Main-transcript messages kept ahead of a subagent's own activity. */
export const SUBAGENT_PARENT_MESSAGES = 3;
const AGENT_ID = /^[A-Za-z0-9_-]{1,128}$/;

/**
 * A subagent's own transcript. Claude Code gives a subagent's hooks the main
 * session's `transcript_path` (`<dir>/<session>.jsonl`) and writes the
 * subagent's entries to `<dir>/<session>/subagents/agent-<agent_id>.jsonl`.
 */
export function subagentTranscriptPath(file, agentId) {
  if (typeof file !== "string" || !path.isAbsolute(file) || !file.endsWith(".jsonl")) return undefined;
  if (typeof agentId !== "string" || !AGENT_ID.test(agentId)) return undefined;
  return path.join(path.dirname(file), path.basename(file, ".jsonl"), "subagents", `agent-${agentId}.jsonl`);
}

/** User messages kept from before the recent window (plan C1b). */
export const CONTEXT_EARLIER_USER_MESSAGES = 3;
/** Typed messages not yet shown to the agent that are sent at most. */
export const CONTEXT_PENDING_MESSAGES = 2;

/**
 * Optional user-configured workspace wake and agent-relay patterns driven by
 * `MODELWARDEN_WAKE_NOTICE_REGEX` and `MODELWARDEN_AGENT_RELAY_REGEX` (default
 * empty / inert). Matches the proxy's judge_context predicates so operators
 * using automated workspace relays can demote them without baking private
 * protocols into customer plugins.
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
 * A user message holding the user's own words: not a configured wake line,
 * not a configured post relayed from another agent.
 */
function isUserWords(message) {
  return message.role === "user" && !isWakeLine(message.content) && !isAgentRelay(message.content);
}

/**
 * Recent messages of one transcript source, with the user's latest request
 * pinned first when the recent messages hold none. Without a `maxMessages`
 * window (the hook passes none) that is every message of the read tail. With
 * one (offline replay), the user's own words outlive it: up to
 * CONTEXT_EARLIER_USER_MESSAGES older user messages of the read tail come
 * first. Messages the user typed but Claude Code has not delivered yet come
 * last (judge error 4e69059b: the judge decided on an older instruction the
 * user had since changed).
 */
function recentContext(source, { tailBytes, scanBytes, maxMessages = Infinity, earlierUsers = 0 }) {
  const tailBuf = source.tail(tailBytes);
  const tail = parseTranscriptLines(bufferTailLines(tailBuf, tailBytes < source.size));
  const pending = maxMessages < 1 ? [] : tail.pending.slice(-CONTEXT_PENDING_MESSAGES);
  const recent = maxMessages < 1 ? [] : tail.messages.slice(-maxMessages);
  const readOlder = () => {
    if (source.size <= tailBytes || scanBytes <= tailBytes) return undefined;
    const olderLines = selectOlderUserCandidateLines(
      olderLinesBeforeTail(source, tailBytes, scanBytes, tailBuf),
    );
    return parseTranscriptLines(olderLines);
  };
  if (recent.some(isUserWords)) {
    const before = tail.messages.slice(0, Math.max(0, tail.messages.length - recent.length));
    let earlier = earlierUsers < 1 ? [] : before.filter(isUserWords).slice(-earlierUsers);
    const recentUserCount = recent.filter(isUserWords).length;
    if (earlierUsers > 0 && earlier.length < earlierUsers && recentUserCount + earlier.length < 1 + earlierUsers) {
      const older = readOlder();
      if (older !== undefined) {
        const need = Math.min(earlierUsers - earlier.length, 1 + earlierUsers - recentUserCount - earlier.length);
        earlier = [...older.messages.filter(isUserWords).slice(-need), ...earlier];
      }
    }
    return [...earlier, ...recent, ...pending];
  }

  if (maxMessages < 1) return [...recent, ...pending];
  // The newest user message plus up to `earlierUsers` earlier ones decide,
  // searched in the bounded wider window before Claude Code's `last-prompt`
  // record is used: that record lags behind every message typed mid-turn, so
  // taking it first pinned the turn's older request while the owner's later
  // go-ahead lay just beyond the tail.
  const wantUsers = 1 + Math.max(0, earlierUsers);
  let users = tail.messages.filter(isUserWords).slice(-wantUsers);
  let older;
  if (users.length < wantUsers) {
    older = readOlder();
    if (older !== undefined) {
      const olderUsers = older.messages.filter(isUserWords).slice(-(wantUsers - users.length));
      users = [...olderUsers, ...users];
    }
  }
  if (users.length === 0) {
    const lastPrompt = promptRecordText(tail.lastPrompt) ?? promptRecordText(older?.lastPrompt);
    if (lastPrompt !== undefined) users = [{ role: "user", content: lastPrompt }];
  }
  // No words of the user's own in reach: the newest notice stands first, as
  // before wake lines were told apart (the proxy labels it).
  if (users.length === 0 && !recent.some((message) => message.role === "user")) {
    const notice =
      tail.messages.findLast((message) => message.role === "user") ??
      older?.messages.findLast((message) => message.role === "user");
    if (notice !== undefined) users = [notice];
  }
  if (users.length === 0) return [...recent, ...pending];
  const tailWindow = maxMessages <= 1 ? [] : tail.messages.slice(-(maxMessages - 1));
  return [...users, ...tailWindow, ...pending];
}

/** Bytes first read from a subagent transcript's start for its task. */
const SUBAGENT_TASK_FIRST_BYTES = 64 * 1024;

/**
 * The first task the parent agent gave a subagent: its transcript's first
 * user-role message, read line by line from the start. In a long subagent
 * run it lies before the tail. The read starts small and grows only while no
 * complete line holds the task (a long task), up to `scanBytes`.
 */
function subagentTask(source, scanBytes) {
  for (let bytes = SUBAGENT_TASK_FIRST_BYTES; ; bytes *= 4) {
    const limit = Math.min(bytes, scanBytes);
    for (const line of headLines(source, limit)) {
      const task = parseTranscriptLines([line]).messages.find((message) => message.role === "user");
      if (task !== undefined) return task;
    }
    if (limit >= scanBytes || limit >= source.size) return undefined;
  }
}

/**
 * A subagent's activity as agent-authored messages. Its user-role entries are
 * the task the parent agent wrote, never the user's own words, so every
 * message is sent with the assistant role and labelled. The first task is
 * always sent (owner #20231: the lead's latest instruction), read from the
 * transcript's start when the tail no longer holds it.
 */
function subagentContext(source, { tailBytes, scanBytes, maxMessages = Infinity }) {
  if (maxMessages < 1) return [];
  let { messages } = parseTranscriptLines(tailLines(source, tailBytes));
  messages = messages.slice(-maxMessages);
  if (source.size > tailBytes && !messages.some((message) => message.role === "user")) {
    const task = subagentTask(source, scanBytes);
    if (task !== undefined) messages = [task, ...messages];
  }
  return messages.map((message) => ({
    role: "assistant",
    content: whole(message.role === "user" ? `${SUBAGENT_TASK_LABEL}${message.content}` : `[subagent] ${message.content}`),
  }));
}

/**
 * The messages never left out to fit the body limit: the user's newest words
 * (not a wake line, not a message typed but not yet shown) and every subagent
 * task.
 */
function keptIndexes(messages) {
  const kept = new Set();
  const newest = messages.findLastIndex((message) => isUserWords(message) && !message.content.startsWith(PENDING_LABEL));
  if (newest >= 0) kept.add(newest);
  messages.forEach((message, index) => {
    if (message.role === "assistant" && message.content.startsWith(SUBAGENT_TASK_LABEL)) kept.add(index);
  });
  return kept;
}

/**
 * The hook request under HOOK_BODY_MAX_BYTES (the proxy refuses a body over
 * 10 MiB), the only limit the plugin applies to the context (owner
 * 2026-11-24): older messages other than the kept ones go first, then a kept
 * message is cut with CUT_TO_FIT_NOTE, and without room even for that the
 * context is left out. The call itself is never changed.
 */
export function fitContextToBody(payload, maxBytes = HOOK_BODY_MAX_BYTES) {
  const messages = payload.context?.messages;
  if (!Array.isArray(messages)) return payload;
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");
  if (bytes(payload) <= maxBytes) return payload;
  const kept = keptIndexes(messages);
  const sizes = messages.map((message) => bytes(message) + 1);
  let total = bytes(payload);
  const include = messages.map(() => true);
  for (let index = 0; index < messages.length && total > maxBytes; index += 1) {
    if (kept.has(index)) continue;
    include[index] = false;
    total -= sizes[index];
  }
  let fitted = messages.filter((_, index) => include[index]);
  if (total > maxBytes) {
    // Six bytes a UTF-16 unit at most once escaped, so the cut always fits.
    const over = total - maxBytes;
    fitted = fitted.map((message) => {
      const size = bytes(message.content);
      if (size <= over + CUT_TO_FIT_NOTE.length * 6) return message;
      const room = Math.floor((size - over) / 6) - CUT_TO_FIT_NOTE.length;
      return { role: message.role, content: cutText(message.content, Math.max(0, room), CUT_TO_FIT_NOTE) };
    });
  }
  const fittedPayload = { ...payload, context: { ...payload.context, messages: fitted } };
  if (bytes(fittedPayload) <= maxBytes) return fittedPayload;
  const { context: _dropped, ...withoutContext } = payload;
  return withoutContext;
}

function withSource(file, use) {
  let fd;
  try {
    const openFlags = fsConstants.O_RDONLY
      | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(file, openFlags);
    if (!fstatSync(fd).isFile()) return [];
    return use(fileSource(fd));
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function contextFrom(mainSource, sideSource, { tailBytes, scanBytes, maxMessages }) {
  if (sideSource === undefined) {
    return mainSource === undefined
      ? []
      : recentContext(mainSource, {
          tailBytes,
          scanBytes,
          maxMessages,
          earlierUsers: CONTEXT_EARLIER_USER_MESSAGES,
        });
  }
  const parentLimit = Math.min(SUBAGENT_PARENT_MESSAGES, maxMessages);
  const parent = mainSource === undefined
    ? []
    : recentContext(mainSource, { tailBytes, scanBytes, maxMessages: parentLimit });
  const side = subagentContext(sideSource, { tailBytes, scanBytes, maxMessages: maxMessages - parent.length });
  return [...parent, ...side];
}

/**
 * The conversation messages from Claude Code's session transcript (JSON
 * Lines), for the judge's "Recent Conversation" section: every message of the
 * last TRANSCRIPT_TAIL_BYTES, whole (`maxMessages` is for offline replay; the
 * hook passes none). The user's latest request is always included: when
 * it is not among the recent messages it is taken from the tail, from Claude
 * Code's `last-prompt` record, or from a bounded wider scan, and placed
 * first. For a subagent's call (`agentId`), the main transcript gives the
 * user's request and the parent's latest messages, followed by the
 * subagent's own recent activity. Returns [] on any problem: context is
 * optional and must never block or fail the tool-call check.
 */
export function readTranscriptContext(file, {
  agentId,
  tailBytes = TRANSCRIPT_TAIL_BYTES,
  scanBytes = REQUEST_SCAN_BYTES,
  maxMessages = Infinity,
} = {}) {
  if (typeof file !== "string" || file === "" || !path.isAbsolute(file)) return [];
  const options = { tailBytes, scanBytes, maxMessages };
  const sideFile = subagentTranscriptPath(file, agentId);
  if (sideFile !== undefined) {
    try {
      return withSource(sideFile, (side) => {
        try {
          return withSource(file, (main) => contextFrom(main, side, options));
        } catch {
          return contextFrom(undefined, side, options);
        }
      });
    } catch {
      // No readable subagent transcript: the main transcript alone.
    }
  }
  try {
    return withSource(file, (source) => contextFrom(source, undefined, options));
  } catch {
    return [];
  }
}

/** Transcript lines up to and including the entry that holds `tool_use` id. */
function linesUpTo(text, toolUseId) {
  const lines = text.split("\n");
  for (let index = lines.length - 1; index >= 0; index -= 1) {
    if (!lines[index].includes(toolUseId)) continue;
    let entry;
    try {
      entry = JSON.parse(lines[index]);
    } catch {
      continue;
    }
    const content = entry?.message?.content;
    if (
      entry?.type === "assistant" &&
      Array.isArray(content) &&
      content.some((block) => block?.type === "tool_use" && block.id === toolUseId)
    ) {
      return { lines: lines.slice(0, index + 1), timestamp: entry.timestamp };
    }
  }
  return undefined;
}

function linesUntil(text, timestamp) {
  const lines = text.split("\n");
  const cutAt = Date.parse(timestamp);
  if (Number.isNaN(cutAt)) return undefined;
  let end = 0;
  for (let index = 0; index < lines.length; index += 1) {
    let entry;
    try {
      entry = JSON.parse(lines[index]);
    } catch {
      continue;
    }
    const at = Date.parse(entry?.timestamp);
    if (!Number.isNaN(at) && at > cutAt) break;
    end = index + 1;
  }
  return lines.slice(0, end);
}

/**
 * Offline replay only: the context the PreToolUse hook would have sent for
 * the call `toolUseId`, read from saved transcripts cut at that call. For a
 * subagent's call (`agentId`), the subagent transcript is cut at the call and
 * the main transcript at the call's timestamp. Returns undefined when the
 * call cannot be located.
 */
export function readTranscriptContextUpTo(file, toolUseId, { agentId, ...rest } = {}) {
  const options = {
    tailBytes: rest.tailBytes ?? TRANSCRIPT_TAIL_BYTES,
    scanBytes: rest.scanBytes ?? REQUEST_SCAN_BYTES,
    maxMessages: rest.maxMessages ?? Infinity,
  };
  if (typeof toolUseId !== "string" || toolUseId === "") return undefined;
  const asSource = (lines) => bufferSource(Buffer.from(lines.join("\n"), "utf8"));
  const mainText = readFileSync(file, "utf8");
  if (agentId === undefined) {
    const cut = linesUpTo(mainText, toolUseId);
    return cut === undefined ? undefined : contextFrom(asSource(cut.lines), undefined, options);
  }
  const sideFile = subagentTranscriptPath(file, agentId);
  if (sideFile === undefined) return undefined;
  const sideCut = linesUpTo(readFileSync(sideFile, "utf8"), toolUseId);
  if (sideCut === undefined) return undefined;
  const mainLines = linesUntil(mainText, sideCut.timestamp);
  return contextFrom(mainLines === undefined ? undefined : asSource(mainLines), asSource(sideCut.lines), options);
}

// ---------------------------------------------------------------------------
// Per-user state directory helpers.
// ---------------------------------------------------------------------------

/** The private per-user directory for the plugin's state: the plugin data
 *  directory, otherwise the user's state directory. */
export function stateRoot(env = process.env, platform = process.platform) {
  const data = firstNonEmpty(env.CLAUDE_PLUGIN_DATA);
  if (data && path.isAbsolute(data)) return data;
  const home = firstNonEmpty(env.HOME, env.USERPROFILE);
  if (platform === "win32") {
    const local = firstNonEmpty(env.LOCALAPPDATA);
    return local ? path.win32.join(local, "modelwarden-cc") : "";
  }
  const xdg = firstNonEmpty(env.XDG_STATE_HOME);
  const base = xdg && path.posix.isAbsolute(xdg) ? xdg : home ? path.posix.join(home, ".local", "state") : "";
  return base ? path.posix.join(base, "modelwarden-cc") : "";
}

function stateFile(root, name, platform) {
  return platform === "win32" ? path.win32.join(root, name) : path.posix.join(root, name);
}

// ---------------------------------------------------------------------------
// The proxy's time for one call (T), kept per session.
// ---------------------------------------------------------------------------
//
// The proxy sends T (`hook_budget_ms`) in every verdict and in /health (plan
// hook-deadline-follows-timeout-020). Each PreToolUse is a new process, so the
// latest T of a session is kept in a private file in the plugin's state
// directory: <state>/hook-budget/<sha256(session)[:32]>.json, 0600 in a 0700
// directory. A cached T can only lengthen the wait (preToolUseWaitMs), up to
// Claude Code's timeout. Reading or writing it never changes a verdict.

export const HOOK_BUDGET_DIR = "hook-budget";
const HOOK_BUDGET_MAX_BYTES = 256;
/** Files of sessions idle this long are removed when another session writes. */
export const HOOK_BUDGET_MAX_AGE_MS = 7 * 24 * 3_600_000;

/** This session's T file, or "" without a session or a state directory. */
export function hookBudgetFile(sessionId, env = process.env, platform = process.platform) {
  if (typeof sessionId !== "string" || sessionId === "") return "";
  const root = stateRoot(env, platform);
  if (!root) return "";
  const digest = createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32);
  return stateFile(stateFile(root, HOOK_BUDGET_DIR, platform), `${digest}.json`, platform);
}

/**
 * This session's cached T, or undefined. Read strictly: a regular file opened
 * without following a symlink, owned by this user with mode 0600 (not checked
 * on native Windows), at most 256 bytes, `{"hook_budget_ms": <positive integer>}`.
 */
export function readHookBudget(sessionId, env = process.env, platform = process.platform) {
  const file = hookBudgetFile(sessionId, env, platform);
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
    const document = JSON.parse(buffer.subarray(0, length).toString("utf8"));
    return validHookBudget(document?.hook_budget_ms);
  } catch {
    return undefined;
  } finally {
    closeSync(fd);
  }
}

/**
 * Keep `value` as this session's T when it is a positive integer and differs
 * from the cached one. Best effort: returns whether the file now holds it, and
 * never throws.
 */
export function writeHookBudget(sessionId, value, env = process.env, { platform = process.platform, now = Date.now() } = {}) {
  const file = hookBudgetFile(sessionId, env, platform);
  if (!file) return false;
  const pathOf = platform === "win32" ? path.win32 : path.posix;
  return writeHookBudgetFile(pathOf.dirname(file), pathOf.basename(file, ".json"), value, { platform, now });
}

/**
 * writeHookBudget by the file's parts: `dir` an absolute hook-budget folder,
 * `name` the 32-hex session digest. The detached writer gets only these and T,
 * never the session id (keepHookBudgetLater).
 */
export function writeHookBudgetFile(dir, name, value, { platform = process.platform, now = Date.now() } = {}) {
  const budget = validHookBudget(value);
  const pathOf = platform === "win32" ? path.win32 : path.posix;
  if (budget === undefined || typeof dir !== "string" || !pathOf.isAbsolute(dir)
    || pathOf.basename(dir) !== HOOK_BUDGET_DIR || typeof name !== "string" || !/^[0-9a-f]{32}$/.test(name)) return false;
  const file = stateFile(dir, `${name}.json`, platform);
  if (readHookBudgetAt(file, platform) === budget) return true;
  const temporary = `${file}.${process.pid}.${now}.tmp`;
  try {
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    if (!isPrivateOwnedEntry(dir, platform, { directory: true })) return false;
    writeFileSync(temporary, JSON.stringify({ hook_budget_ms: budget }), { mode: 0o600, flag: "wx" });
    renameSync(temporary, file);
  } catch (error) {
    try {
      rmSync(temporary, { force: true });
    } catch {
      // `force` only covers ENOENT: a data path that is not a directory
      // (ENOTDIR) must not turn this best-effort write into a failed check.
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
 * write or sweep can't hold it past its answer: the agent waits for this
 * process to exit. In-process that can't be bounded, because process.exit
 * joins libuv's threadpool and a stalled async write holds the exit too.
 * The writer is this Node (process.execPath, no PATH lookup)
 * running HOOK_BUDGET_WRITER, which imports this module from the folder in
 * its argv; no new file ships. Its argv holds only this folder (never the entry module),
 * the hook-budget folder, the 32-hex name and T: never the session id. Its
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
    if (!/^[0-9a-f]{32}\.json(\.\d+\.\d+\.tmp)?$/.test(name)) continue;
    const file = path.join(dir, name);
    try {
      const stat = lstatSync(file);
      if (stat.isFile() && now - stat.mtimeMs > HOOK_BUDGET_MAX_AGE_MS) unlinkSync(file);
    } catch {
      // Another session's hook may have removed or replaced it: nothing to do.
    }
  }
}

// ---------------------------------------------------------------------------
// Ask markers: link a PreToolUse `ask` to its PermissionRequest hook.
// ---------------------------------------------------------------------------
//
// Claude Code gives the PermissionRequest hook no `tool_use_id`. When the
// PreToolUse verdict is `ask`, that hook writes one marker per call,
// `<markers>/<key>/<tool_use_id>`, before printing the ask; `key` is a digest
// of the session, the subagent id and the tool input in canonical key order.
// The PermissionRequest hook claims exactly one marker by renaming it, oldest
// first, so two identical parallel asks claim two markers. Markers hold only
// identifiers and a timestamp, never tool input.

/** A marker is claimable this long (the longest a dialog stays open). */
export const MARKER_TTL_MS = 600_000;
/** An unclaimed marker of the same session and tool this young means the
 *  dialog is ModelWarden's even though its input did not match. */
export const UNMATCHED_MARKER_MS = 10_000;
const CLAIMED_SUFFIX = ".claimed";
const MARKER_NAME = /^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,199}$/;
/** A marker being written: never claimed, swept only once older than the TTL. */
const TEMP_PREFIX = ".tmp-";

/**
 * Deterministic marker filename for a `tool_use_id` that always satisfies
 * `MARKER_NAME` (1..200 chars, no leading dot, no `.claimed` suffix). Valid
 * marker names stay unchanged; non-label, >200-char, leading-dot, or
 * `.claimed`-suffixed IDs hash to `mw_<sha256_hex>`.
 */
export function askMarkerName(toolUseId) {
  if (typeof toolUseId !== "string" || toolUseId === "") return undefined;
  const normalized = sanitizeLabel(toolUseId, 200);
  if (normalized && MARKER_NAME.test(normalized) && !normalized.endsWith(CLAIMED_SUFFIX)) {
    return normalized;
  }
  return `mw_${createHash("sha256").update(toolUseId, "utf8").digest("hex")}`;
}

/** The JSON value with object keys sorted, recursively. */
export function canonicalJson(value) {
  if (Array.isArray(value)) return value.map(canonicalJson);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) out[key] = canonicalJson(value[key]);
    return out;
  }
  return value;
}

/** Private per-user directory for ask markers, below the plugin's state
 *  directory. */
export function markerRoot(env = process.env, platform = process.platform) {
  const root = stateRoot(env, platform);
  return root ? stateFile(root, "ask-markers", platform) : "";
}

export function markerKey(sessionId, agentId, toolInput) {
  return createHash("sha256")
    .update(JSON.stringify([String(sessionId), agentId ?? "", canonicalJson(toolInput ?? null)]))
    .digest("hex")
    .slice(0, 40);
}

function privateDir(dir) {
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (process.platform !== "win32" && typeof process.getuid === "function") {
    const stat = statSync(dir);
    if (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0) {
      throw new Error("the marker directory is not private");
    }
  }
}

/** Write the marker for an asked call (written, synced and closed before the
 *  hook prints `ask`). It is written under a temporary name and renamed into
 *  place, so a concurrent sweep never sees a half-written marker; a repeated
 *  ask of the same call replaces its marker. `holdTtlSecs` is the hold time
 *  the dialog names. Throws on any failure: the caller denies. */
export function writeAskMarker(
  root,
  { sessionId, agentId, toolName, toolUseId, toolInput, holdTtlSecs, now = Date.now() },
) {
  if (!root) throw new Error("no marker directory");
  if (typeof toolUseId !== "string" || !MARKER_NAME.test(toolUseId) || toolUseId.endsWith(CLAIMED_SUFFIX)) {
    throw new Error("the call has no usable tool_use_id");
  }
  const dir = path.join(root, markerKey(sessionId, agentId, toolInput));
  const body = JSON.stringify({
    created: now,
    session_id: sessionId,
    tool_name: toolName,
    ...(Number.isInteger(holdTtlSecs) && holdTtlSecs > 0 ? { hold_ttl_secs: holdTtlSecs } : {}),
  });
  for (let attempt = 0; ; attempt += 1) {
    try {
      privateDir(root);
      privateDir(dir);
      const temp = path.join(dir, `${TEMP_PREFIX}${toolUseId}-${process.pid}-${now}`);
      const fd = openSync(temp, "w", 0o600);
      try {
        writeSync(fd, body);
        fsyncSync(fd);
      } finally {
        closeSync(fd);
      }
      renameSync(temp, path.join(dir, toolUseId));
      return;
    } catch (error) {
      // A sweep removed the empty directory between the check and the
      // write: make it again, once.
      if (error?.code !== "ENOENT" || attempt > 0) throw error;
    }
  }
}

/** Remove a marker directory only when it is empty; never throws. */
function removeIfEmpty(dir) {
  try {
    rmdirSync(dir);
  } catch {
    // Not empty (another hook wrote a marker meanwhile) or already gone.
  }
}

/** Age of a file from its mtime; a file that cannot be read is new. */
function fileAgeMs(file, now) {
  try {
    return now - statSync(file).mtimeMs;
  } catch {
    return 0;
  }
}

function readMarker(file) {
  try {
    const value = JSON.parse(readFileSync(file, "utf8"));
    return value && typeof value === "object" && typeof value.created === "number" ? value : undefined;
  } catch {
    return undefined;
  }
}

function listDir(dir) {
  try {
    return readdirSync(dir);
  } catch {
    return [];
  }
}

/**
 * Claim one marker for a PermissionRequest. Returns
 * - `{ kind: "exact", toolUseId }`: the oldest unclaimed marker of exactly
 *   this session, subagent and input, at most MARKER_TTL_MS old (renamed so
 *   no other hook can claim it);
 * - `{ kind: "unmatched" }`: none matched exactly, but an unclaimed marker of
 *   the same session and tool is younger than UNMATCHED_MARKER_MS, so this
 *   dialog is ModelWarden's ask with an input that changed on the way;
 * - `undefined`: not ModelWarden's ask (Claude Code's own permission dialog).
 */
export function claimAskMarker(root, { sessionId, agentId, toolName, toolInput, now = Date.now() }) {
  if (!root) return undefined;
  const dir = path.join(root, markerKey(sessionId, agentId, toolInput));
  const candidates = listDir(dir)
    .filter((name) => MARKER_NAME.test(name) && !name.includes(CLAIMED_SUFFIX))
    .map((name) => ({ name, marker: readMarker(path.join(dir, name)) }))
    .filter(({ marker }) => marker && now - marker.created <= MARKER_TTL_MS)
    .sort((a, b) => a.marker.created - b.marker.created || a.name.localeCompare(b.name));
  for (const { name, marker } of candidates) {
    try {
      renameSync(path.join(dir, name), path.join(dir, `${name}${CLAIMED_SUFFIX}`));
      return { kind: "exact", toolUseId: name, ...holdTtlOf(marker) };
    } catch {
      // Another hook claimed it first: try the next one.
    }
  }
  for (const key of listDir(root)) {
    for (const name of listDir(path.join(root, key))) {
      if (name.includes(CLAIMED_SUFFIX) || name.startsWith(TEMP_PREFIX)) continue;
      const marker = readMarker(path.join(root, key, name));
      if (
        marker &&
        marker.session_id === sessionId &&
        marker.tool_name === toolName &&
        now - marker.created >= 0 &&
        now - marker.created < UNMATCHED_MARKER_MS
      ) {
        return { kind: "unmatched", ...holdTtlOf(marker) };
      }
    }
  }
  return undefined;
}

/** `{ holdTtlSecs }` when the marker names a hold time, else nothing. */
function holdTtlOf(marker) {
  return Number.isInteger(marker?.hold_ttl_secs) && marker.hold_ttl_secs > 0
    ? { holdTtlSecs: marker.hold_ttl_secs }
    : {};
}

/** Remove this key's unclaimed markers (a later non-ask verdict for the same
 *  call), and every marker older than MARKER_TTL_MS. Age comes from the
 *  marker's own timestamp, or from the file's mtime while it cannot be read,
 *  so a marker being written is never taken for a stale one. Never throws. */
export function sweepAskMarkers(root, { sessionId, agentId, toolInput, now = Date.now() } = {}) {
  if (!root) return;
  const current = sessionId === undefined ? undefined : markerKey(sessionId, agentId, toolInput);
  for (const key of listDir(root)) {
    const dir = path.join(root, key);
    for (const name of listDir(dir)) {
      const file = path.join(dir, name);
      const marker = name.startsWith(TEMP_PREFIX) ? undefined : readMarker(file);
      const stale = (marker ? now - marker.created : fileAgeMs(file, now)) > MARKER_TTL_MS;
      const superseded = key === current && marker && !name.includes(CLAIMED_SUFFIX);
      if (stale || superseded) rmSync(file, { force: true });
    }
    removeIfEmpty(dir);
  }
}

/**
 * The outcome of a call ends its marker. Returns true when the call's marker
 * was never claimed (a tripwire: a PreToolUse ask whose PermissionRequest
 * never came, as in `claude -p`). Never throws.
 */
export function finishAskMarker(root, { sessionId, agentId, toolInput, toolUseId }) {
  if (!root || typeof toolUseId !== "string" || !MARKER_NAME.test(toolUseId)) return false;
  const dir = path.join(root, markerKey(sessionId, agentId, toolInput));
  let unconsumed = false;
  try {
    statSync(path.join(dir, toolUseId));
    unconsumed = true;
  } catch {
    unconsumed = false;
  }
  rmSync(path.join(dir, toolUseId), { force: true });
  rmSync(path.join(dir, `${toolUseId}${CLAIMED_SUFFIX}`), { force: true });
  removeIfEmpty(dir);
  return unconsumed;
}

/** A hold time for people: seconds below 90 s, else whole minutes. */
export function holdDuration(seconds) {
  const secs = Math.max(1, Math.round(Number(seconds) || 0));
  if (secs < 90) return secs === 1 ? "1 second" : `${secs} seconds`;
  const mins = Math.round(secs / 60);
  return mins === 1 ? "1 minute" : `${mins} minutes`;
}

/** The PreToolUse `ask` notice. It names the local approvals CLI only when the
 *  proxy will list the call there (`listed`), and says what happens without a
 *  dialog: in `claude -p` the call is refused and nothing waits. */
export function askHoldNotice(seconds, listed = true) {
  const page = listed
    ? "While this confirmation dialog is open, the same call is also listed in the ModelWarden approvals CLI (mw-proxy approvals); an unanswered dialog"
    : "An unanswered dialog";
  return `${page} is denied after ${holdDuration(seconds)}. Without a dialog (claude -p) the call is refused and nothing waits for approval.`;
}

/** Whether an `allow` from this proxy can be trusted: a loopback address, or
 *  HTTPS to another host (plain HTTP across a network could be rewritten). */
export function trustedForAllow(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol === "https:") return true;
    const host = url.hostname.replace(/^\[|\]$/g, "");
    return url.protocol === "http:" && (host === "localhost" || host === "::1" || /^127\./.test(host));
  } catch {
    return false;
  }
}

/** Seconds a confirmation waits: MODELWARDEN_HOLD_SECS clamped to [10, 540],
 *  else 240 (the proxy's answer replaces it with the hold's real TTL). */
export function holdSeconds(env = process.env) {
  const raw = Number.parseInt(firstNonEmpty(env.MODELWARDEN_HOLD_SECS) ?? "", 10);
  if (!Number.isFinite(raw)) return DEFAULT_HOLD_SECS;
  return Math.min(Math.max(raw, MIN_HOLD_SECS), MAX_HOLD_SECS);
}
export const DEFAULT_HOLD_SECS = 240;
export const MIN_HOLD_SECS = 10;
export const MAX_HOLD_SECS = 540;
/** The proxy ends a hold 5 s before the deadline the plugin sends, in whole
 *  seconds, so the plugin's local deadline is the named hold time plus this
 *  margin (one more second absorbs the rounding and the request's latency). */
export const HOLD_DEADLINE_MARGIN_SECS = 6;
/** The PermissionRequest HTTP wait ends this long after the local deadline,
 *  so the proxy's own expiry answer (deadline - 5 s) always arrives first. */
export const HOLD_HTTP_GRACE_MS = 10_000;
/** The PermissionRequest hook's hard timer fires this long after the local
 *  deadline: at most 555 s, below the 600 s hook timeout in hooks.json. */
export const HOLD_HARD_TIMER_GRACE_MS = 15_000;
