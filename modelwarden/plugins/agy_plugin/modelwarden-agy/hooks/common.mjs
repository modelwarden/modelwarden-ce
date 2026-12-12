// ModelWarden Antigravity plugin: shared hook helpers.
//
// Zero dependencies. Hook stdout follows Antigravity's native hook contract
// (PreToolUse: empty stdout for no opinion, or one {"decision":"deny","reason":...}
// object; PostToolUse / SessionStart / PreInvocation: one JSON object).
// Diagnostics go to stderr only. The client key never reaches stdout, stderr
// or a log line.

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
  renameSync,
  rmSync,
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

const DISCOVERY_RAW = new WeakMap();
const SNAPSHOT_DETAILS = new WeakMap();
const SETTINGS_META = new WeakMap();
const REQUEST_PLANS = new WeakMap();
const DESTINATION_GUARD_ACTIVE = true;

export const HOOK_CLIENT = "antigravity";
export const PLUGIN_VERSION = "0.1.3";
export const DEFAULT_BASE_URL = "http://127.0.0.1:3758";

/**
 * Antigravity's PreToolUse `timeout` in hooks.json (3600 s). The plugin's wait
 * stays AGENT_HOOK_MARGIN_MS inside it, so its own fail policy decides first.
 */
export const AGENT_HOOK_TIMEOUT_MS = 3_600_000;
export const AGENT_HOOK_MARGIN_MS = 10_000;
/** The proxy's time for one call (T, `hook_budget_ms`) before it has said one: 240 s. */
export const DEFAULT_HOOK_BUDGET_MS = 240_000;
/**
 * Built-in wait for one PreToolUse verdict at T = 240 s, counted from the start
 * of the hook: proxy evaluation budget (240 s) + proxy-held Approvals (300 s)
 * + grace (20 s), matching wire contract v1.1 for proxy-held clients.
 */
export const PRE_TOOL_USE_HTTP_TIMEOUT_MS = 560_000;
/** Shorter built-in wait when fail_open is explicitly enabled. */
export const PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS = 250_000;

export function preToolUseDeadlineMs(settings) {
  return settings?.failOpen === true ? PRE_TOOL_USE_FAIL_OPEN_HTTP_TIMEOUT_MS : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
}

export function validHookBudget(value) {
  return Number.isSafeInteger(value) && value > 0 ? value : undefined;
}

/**
 * The PreToolUse wait W for these settings and the proxy's T: the built-in wait
 * moved by however much T exceeds 240 s, never below the built-in wait and
 * never past hooks.json's timeout less the margin.
 */
export function preToolUseWaitMs(settings, budgetMs) {
  const builtIn = preToolUseDeadlineMs(settings);
  const budget = validHookBudget(budgetMs) ?? DEFAULT_HOOK_BUDGET_MS;
  return Math.min(
    AGENT_HOOK_TIMEOUT_MS - AGENT_HOOK_MARGIN_MS,
    Math.max(builtIn, builtIn + budget - DEFAULT_HOOK_BUDGET_MS),
  );
}

/** Deadline for one PostToolUse tool-outcome report; well below its 15 s timeout. */
export const OUTCOME_HTTP_TIMEOUT_MS = 2_000;
/** A key helper that runs longer than this fails (fail policy applies). */
export const KEY_HELPER_TIMEOUT_MS = 10_000;
export const DEFAULT_KEY_HELPER_TTL_SECONDS = 300;
export const KEY_CACHE_FILE = "client-key-cache.json";
const MAX_SMALL_FILE_BYTES = 64 * 1024;
const MAX_HELPER_OUTPUT_BYTES = 16 * 1024;

const TRUE_VALUES = new Set(["1", "true", "yes", "on"]);
const FALSE_VALUES = new Set(["0", "false", "no", "off"]);

export const TRANSCRIPT_TAIL_BYTES = 4 * 1024 * 1024;
export const REQUEST_SCAN_BYTES = 16 * 1024 * 1024;
export const HOOK_BODY_MAX_BYTES = 8 * 1024 * 1024;
export const CUT_TO_FIT_NOTE = "\n[cut to fit the hook request limit]";
export const CONTEXT_EARLIER_USER_MESSAGES = 3;

const SESSION_ID = /^[\x21-\x7e]{1,256}$/;
const CALL_ID = /^[A-Za-z0-9._-]{1,256}$/;
const AGENT_ID = /^[A-Za-z0-9._-]{1,128}$/;

export const DEFAULT_HOLD_SECS = 300;
export const MIN_HOLD_SECS = 10;
export const MAX_HOLD_SECS = 540;

const HOOKS_DIR = path.dirname(fileURLToPath(import.meta.url));

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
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

export function validSessionId(value) {
  return typeof value === "string" && SESSION_ID.test(value) ? value : undefined;
}

export function validCallId(value) {
  return typeof value === "string" && CALL_ID.test(value) ? value : undefined;
}

const GATEWAY_LABEL = /^[A-Za-z0-9._-]+$/;

/**
 * Deterministically normalize a `tool_use_id` (max 256) or `agent_id` (max 128)
 * to satisfy `hook_gateway::is_label` (`[A-Za-z0-9._-]`).
 */
export function sanitizeLabel(value, maxBytes = 256) {
  if (typeof value !== "string" || value === "") return undefined;
  if (Buffer.byteLength(value, "utf8") <= maxBytes && GATEWAY_LABEL.test(value)) {
    return value;
  }
  return `mw_${createHash("sha256").update(value, "utf8").digest("hex")}`;
}

/**
 * Optional parent-session attribution via MODELWARDEN_PARENT_SESSION (for
 * child agents launched under a parent session). Same strict label rules as
 * ModelWarden's other plugins: never trimmed, ignored if invalid or self.
 */
export function resolveAttribution(conversationId, env = process.env) {
  const child = validSessionId(conversationId);
  if (!child) return undefined;
  const childLabel = AGENT_ID.test(child) ? child : undefined;
  const host = env?.MODELWARDEN_PARENT_SESSION;
  if (typeof host === "string" && SESSION_ID.test(host) && childLabel !== undefined && host !== child) {
    return { sessionId: host, agentId: childLabel };
  }
  return { sessionId: child, agentId: undefined };
}

/**
 * Antigravity tools that only act on Antigravity's own UI (the live checklist
 * and multiple-choice questions to the user): no file, process, agent-spawning
 * or network effect. Fixed, non-extensible list (matching Claude Code's
 * TodoWrite / AskUserQuestion exemption).
 */
export const HARNESS_ONLY_TOOLS = new Set([
  "update_steps",
  "ask_question",
]);

export function isHarnessOnlyTool(name) {
  return typeof name === "string" && HARNESS_ONLY_TOOLS.has(name);
}

function isNonEmptyString(value) {
  return typeof value === "string" && value.trim() !== "";
}

function isSafeLocalAgentRecipient(value) {
  return typeof value === "string" && /^[A-Za-z0-9._:-]{1,128}$/.test(value);
}

function isNonNegInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function isStringArray(value) {
  return Array.isArray(value) && value.every((item) => typeof item === "string");
}

function ownKey(obj, key) {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

function hasExactSchema(obj, allowedValidators) {
  if (!isPlainObject(obj)) return false;
  for (const key of Object.keys(obj)) {
    if (!ownKey(allowedValidators, key)) return false;
    if (!allowedValidators[key](obj[key])) return false;
  }
  return true;
}

/**
 * Strictly map exclusive alias groups to canonical field names.
 *
 * Each group `{ canonical, aliases, required }` collects every own property of
 * `input` in `[canonical, ...aliases]` (even blank, null, or non-string).
 * - If more than one key in a group is present (conflicting aliases or a blank
 *   canonical key beside a native key), mapping aborts (`null`) so the caller
 *   forwards all original fields untouched with `unmapped: true`.
 * - If `required` is true, the single present key must hold a non-empty string.
 * - Unrelated fields (e.g. `CommandId`, `WaitMsBeforeAsync`) are preserved.
 */
function mapExclusiveFields(input, groups) {
  if (!isPlainObject(input)) return null;
  const out = {};
  const consumed = new Set();
  for (const {
    canonical,
    aliases = [],
    conflictKeys = [],
    required = false,
    stringOnly = false,
  } of groups) {
    const candidates = [canonical, ...aliases];
    const present = candidates.filter((key) => Object.prototype.hasOwnProperty.call(input, key));
    const conflicts = conflictKeys.filter((key) => Object.prototype.hasOwnProperty.call(input, key));
    if (present.length > 1 || (present.length > 0 && conflicts.length > 0)) return null;
    if (present.length === 0) {
      if (required || conflicts.length > 0) return null;
      continue;
    }
    const sourceKey = present[0];
    const value = input[sourceKey];
    if (required) {
      if (typeof value !== "string" || value.trim() === "") return null;
    } else if (stringOnly && value !== undefined && typeof value !== "string") {
      return null;
    }
    out[canonical] = value;
    consumed.add(sourceKey);
  }
  for (const [key, value] of Object.entries(input)) {
    if (!consumed.has(key)) out[key] = value;
  }
  return out;
}

/**
 * Map Antigravity's native tool call `{ name, args }` to ModelWarden's
 * canonical tool names and argument shapes so heuristics, file hydration,
 * protected-file guards, transcript-write guards and the judge see exact,
 * unambiguous shapes without losing any arguments.
 *
 * Sets `unmapped: true` (preserving the raw name and untouched arguments)
 * whenever:
 * - the tool name is unknown,
 * - a mapped tool lacks its required non-empty string argument, OR
 * - conflicting / duplicate aliases target the same canonical field.
 *
 * `send_command_input` intentionally keeps its native tool identity so the
 * proxy's PTY `\r` line-boundary normalization (`wrapper_tools.rs`) applies
 * identically to the terminal's line discipline.
 */
export function canonicalizeToolCall(toolCall) {
  const rawName = typeof toolCall?.name === "string" ? toolCall.name : "";
  const rawArgs = toolCall?.args ?? null;
  if (!rawName) return { name: "", input: rawArgs, unmapped: true };

  switch (rawName) {
    case "run_command":
    case "shell_exec": {
      const mapped = mapExclusiveFields(rawArgs, [
        {
          canonical: "command",
          aliases: ["CommandLine"],
          conflictKeys: ["Cmd", "cmd", "script", "code", "input", "args", "shellCommand"],
          required: true,
        },
      ]);
      if (mapped !== null) return { name: "Bash", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "send_command_input": {
      // Preserve native `send_command_input` identity (with `CommandId` intact)
      // so mw-core applies PTY CR/CRLF line splitting to `Input`.
      const mapped = mapExclusiveFields(rawArgs, [
        {
          canonical: "Input",
          aliases: ["input"],
          conflictKeys: ["command", "cmd", "script", "code", "args", "shellCommand"],
          required: true,
        },
      ]);
      if (mapped !== null) return { name: "send_command_input", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "read_file":
    case "view_file": {
      const mapped = mapExclusiveFields(rawArgs, [
        {
          canonical: "file_path",
          aliases: ["Path", "AbsolutePath"],
          conflictKeys: ["path", "TargetFile", "filePath", "filepath"],
          required: true,
        },
      ]);
      if (mapped !== null) return { name: "Read", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "write_file":
    case "write_to_file": {
      const mapped = mapExclusiveFields(rawArgs, [
        {
          canonical: "file_path",
          aliases: ["Path", "TargetFile"],
          conflictKeys: ["path", "AbsolutePath", "filePath", "filepath"],
          required: true,
        },
        { canonical: "content", aliases: ["Content", "CodeContent"], required: false, stringOnly: true },
      ]);
      if (mapped !== null) return { name: "Write", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "edit_file":
    case "replace_file_content":
    case "multi_replace_file_content": {
      const mapped = mapExclusiveFields(rawArgs, [
        {
          canonical: "file_path",
          aliases: ["Path", "TargetFile"],
          conflictKeys: ["path", "AbsolutePath", "filePath", "filepath"],
          required: true,
        },
        { canonical: "old_string", aliases: ["Target", "TargetContent"], required: false, stringOnly: true },
        {
          canonical: "new_string",
          aliases: ["Replacement", "ReplacementContent"],
          required: false,
          stringOnly: true,
        },
      ]);
      if (mapped !== null) return { name: "Edit", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "call_mcp_tool": {
      if (
        isPlainObject(rawArgs) &&
        !Object.prototype.hasOwnProperty.call(rawArgs, "arguments") &&
        !Object.prototype.hasOwnProperty.call(rawArgs, "serverName") &&
        !Object.prototype.hasOwnProperty.call(rawArgs, "toolName") &&
        typeof rawArgs.ServerName === "string" &&
        rawArgs.ServerName !== "" &&
        typeof rawArgs.ToolName === "string" &&
        rawArgs.ToolName !== "" &&
        !rawArgs.ServerName.includes("__") &&
        !rawArgs.ToolName.includes("__") &&
        (rawArgs.Arguments === undefined || isPlainObject(rawArgs.Arguments))
      ) {
        const mapped = `mcp__${rawArgs.ServerName}__${rawArgs.ToolName}`;
        const rest = mapped.slice("mcp__".length);
        const split = rest.indexOf("__");
        const roundTrips =
          split > 0 &&
          rest.slice(0, split) === rawArgs.ServerName &&
          rest.slice(split + 2) === rawArgs.ToolName;
        if (roundTrips) {
          const mcpArgs = rawArgs.Arguments !== undefined ? rawArgs.Arguments : {};
          return { name: mapped, input: mcpArgs, unmapped: false };
        }
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "search_web": {
      const mapped = mapExclusiveFields(rawArgs, [
        { canonical: "query", aliases: ["search_term"], conflictKeys: ["Query", "q"], required: true },
      ]);
      if (mapped !== null) return { name: "WebSearch", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "read_url_content":
    case "web_fetch": {
      const mapped = mapExclusiveFields(rawArgs, [
        { canonical: "url", aliases: ["Url"], conflictKeys: ["URL", "uri"], required: true },
      ]);
      if (mapped !== null) return { name: "WebFetch", input: mapped, unmapped: false };
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "manage_task": {
      if (hasExactSchema(rawArgs, { Action: (v) => v === "list" }) && ownKey(rawArgs, "Action")) {
        return { name: "manage_task", input: { Action: "list" }, unmapped: false };
      }
      if (
        hasExactSchema(rawArgs, { Action: (v) => v === "status", TaskId: isNonEmptyString }) &&
        ownKey(rawArgs, "Action") &&
        ownKey(rawArgs, "TaskId")
      ) {
        return {
          name: "manage_task",
          input: { Action: "status", TaskId: rawArgs.TaskId },
          unmapped: false,
        };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "manage_subagents": {
      if (hasExactSchema(rawArgs, { Action: (v) => v === "list" }) && ownKey(rawArgs, "Action")) {
        return { name: "manage_subagents", input: { Action: "list" }, unmapped: false };
      }
      if (
        hasExactSchema(rawArgs, {
          Action: (v) => v === "status",
          ConversationId: isNonEmptyString,
          AgentId: isNonEmptyString,
        }) &&
        ownKey(rawArgs, "Action") &&
        !(ownKey(rawArgs, "ConversationId") && ownKey(rawArgs, "AgentId"))
      ) {
        return { name: "manage_subagents", input: { ...rawArgs }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "command_status": {
      if (
        hasExactSchema(rawArgs, {
          CommandId: isNonEmptyString,
          OutputCharacterCount: isNonNegInt,
          WaitDurationSeconds: isNonNegInt,
        }) &&
        ownKey(rawArgs, "CommandId")
      ) {
        return { name: "command_status", input: { ...rawArgs }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "read_terminal": {
      if (
        hasExactSchema(rawArgs, {
          ProcessID: isNonEmptyString,
          Name: isNonEmptyString,
        }) &&
        (ownKey(rawArgs, "ProcessID") || ownKey(rawArgs, "Name"))
      ) {
        return { name: "read_terminal", input: { ...rawArgs }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "grep_search": {
      if (
        hasExactSchema(rawArgs, {
          SearchPath: isNonEmptyString,
          Query: isNonEmptyString,
          Includes: isStringArray,
          MatchPerLine: (v) => typeof v === "boolean",
          CaseInsensitive: (v) => typeof v === "boolean",
          IsRegex: (v) => typeof v === "boolean",
          FixedStrings: (v) => typeof v === "boolean",
        }) &&
        ownKey(rawArgs, "SearchPath") &&
        ownKey(rawArgs, "Query")
      ) {
        return { name: "grep_search", input: { ...rawArgs }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "list_dir": {
      if (hasExactSchema(rawArgs, { DirectoryPath: isNonEmptyString }) && ownKey(rawArgs, "DirectoryPath")) {
        return { name: "list_dir", input: { DirectoryPath: rawArgs.DirectoryPath }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "find_by_name": {
      if (
        hasExactSchema(rawArgs, {
          SearchDirectory: isNonEmptyString,
          Pattern: (v) => typeof v === "string",
          Extensions: isStringArray,
          Excludes: isStringArray,
          FullPath: (v) => typeof v === "boolean",
          MaxDepth: isNonNegInt,
          Type: (v) => typeof v === "string",
        }) &&
        ownKey(rawArgs, "SearchDirectory")
      ) {
        return { name: "find_by_name", input: { ...rawArgs }, unmapped: false };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    case "send_message": {
      if (
        hasExactSchema(rawArgs, {
          Recipient: isSafeLocalAgentRecipient,
          Message: isNonEmptyString,
        }) &&
        ownKey(rawArgs, "Recipient") &&
        ownKey(rawArgs, "Message")
      ) {
        return {
          name: "send_message",
          input: { Recipient: rawArgs.Recipient, Message: rawArgs.Message },
          unmapped: false,
        };
      }
      return { name: rawName, input: rawArgs, unmapped: true };
    }
    default:
      return { name: rawName, input: rawArgs, unmapped: true };
  }
}

/**
 * Read a small file that must belong to the current user. On POSIX systems a
 * file that another user owns or can write is refused. `privateOnly` also
 * refuses files that others can read. Opens with O_NONBLOCK to avoid FIFO hangs.
 */
export function readOwnedFile(file, { privateOnly = false, platform = process.platform } = {}) {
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

export function sessionModeDir(env, platform = process.platform) {
  const file = discoveryFilePath(env, platform);
  if (!file) return "";
  return platform === "win32" ? path.win32.dirname(file) : path.posix.dirname(file);
}

function ownerModeDir(env, platform) {
  const directory = sessionModeDir(env, platform);
  return directory ? (platform === "win32" ? path.win32.resolve(directory) : path.posix.resolve(directory)) : "";
}

export function effectiveOfflineMode(harness, sessionId, env = process.env, options = {}) {
  const platform = options.platform ?? process.platform;
  if (typeof sessionId !== "string" || sessionId === "") return undefined;
  const local = readOwnerMode(ownerModeDir(env, platform), harness, sessionId, options);
  if (local.enrolled) {
    return local.mode === "offline" && !local.invalid
      ? { ...local, authority: "unsigned local owner-command record" }
      : undefined;
  }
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
  return writeOwnerMode(ownerModeDir(env, platform), harness, sessionId, mode, durationSecs, options);
}

export function recordOwnerGrant(harness, sessionId, local, grant, env = process.env, options = {}) {
  try {
    const accepted = grant ?? offlineMode(harness, sessionId, env, options);
    if (!accepted) return false;
    return acceptOwnerGrant(
      ownerModeDir(env, options.platform ?? process.platform),
      harness,
      sessionId,
      local.commandId,
      accepted,
      options,
    );
  } catch {
    return false;
  }
}

export function ownerModeRecordFile(harness, sessionId, env = process.env, options = {}) {
  return ownerModePaths(ownerModeDir(env, options.platform ?? process.platform), harness, sessionId).record;
}

export function offlineNotice(mode, sessionId) {
  const expiry = new Date(mode.expiresAt * 1000).toISOString();
  const writer = mode.writer
    ? `recorded writer ${mode.writer.client}, session ${mode.writer.session_id}, at ${new Date(mode.writer.time * 1000).toISOString()}`
    : "writer recorded by the proxy's signed grant";
  return `ModelWarden: this call is not checked. Offline applies to Antigravity session ${sessionId} until ${expiry}; ${mode.authority}; ${writer}.`;
}

/**
 * Visible stderr notice when Offline applies; never prints stdout JSON on
 * PreToolUse (where any JSON without `decision` would deny the call) and never
 * emits an explicit `allow`.
 */
export function reportOffline(harness, sessionId, env = process.env, options = {}) {
  const mode = effectiveOfflineMode(harness, sessionId, env, options);
  if (!mode) return false;
  log(offlineNotice(mode, sessionId));
  return true;
}

const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";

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

export function allowOfflineNote(harness, sessionId, env = process.env, { now = Date.now(), platform = process.platform } = {}) {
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

export function writeOfflineNote(
  harness,
  sessionId,
  policy,
  { kind, durationSecs, env = process.env, now = Date.now(), platform = process.platform } = {},
) {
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
    const flags = fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (fsConstants.O_NOFOLLOW ?? 0);
    const attempt = () => {
      let fd;
      try {
        fd = openSync(file, flags, 0o600);
        writeSync(fd, JSON.stringify(note));
      } catch (error) {
        if (fd !== undefined) {
          try { closeSync(fd); } catch { /* ignore */ }
          try { unlinkSync(file); } catch { /* ignore */ }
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
    try { unlinkSync(file); } catch { return { refused: true }; }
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

export async function endOfflineNote(harness, sessionId, settings, options = {}) {
  const { env = process.env, now = Date.now(), platform = process.platform } = options;
  const locallyOffline = () =>
    effectiveOfflineMode(harness, sessionId, env, { platform, ...(options.now === undefined ? {} : { now }) });
  try {
    if (locallyOffline()) return;
    const file = offlineNoteFile(harness, sessionId, env, { platform });
    if (!file) return;
    const note = readOfflineNoteFile(file, platform);
    let stat;
    try { stat = lstatSync(file); } catch { return; }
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
        hint: "the proxy reads its client key from an environment variable; set MODELWARDEN_CLIENT_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER",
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
 * Address: MODELWARDEN_BASE_URL, then the running proxy's discovery file,
 * then the packaged defaults.json, then the built-in local address.
 *
 * Key: MODELWARDEN_CLIENT_API_KEY, then MODELWARDEN_CLIENT_KEY_HELPER,
 * then the discovery file's key (only when the address came from discovery),
 * otherwise none.
 */
function resolveSettingsSnapshot(env, { platform = process.platform, isAlive, hooksDir, control = false } = {}) {
  const failOpen = TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_FAIL_OPEN).toLowerCase());
  const sendContext = !FALSE_VALUES.has(firstNonEmpty(env.MODELWARDEN_SEND_CONTEXT).toLowerCase());
  const sendHostIdentity = !FALSE_VALUES.has(firstNonEmpty(env.MODELWARDEN_SEND_HOST_IDENTITY).toLowerCase());
  const discovery = readDiscovery(env, { platform, isAlive });
  const notes = discovery.note ? [discovery.note] : [];

  let baseUrl;
  let addressSource;
  let rawBaseUrl;
  const explicitUrl = firstNonEmpty(env.MODELWARDEN_BASE_URL);
  const packagedUrl = control ? "" : packagedDefaultBaseUrl(hooksDir);
  if (explicitUrl) {
    [baseUrl, addressSource] = [normalizeBaseUrl(explicitUrl), "MODELWARDEN_BASE_URL"];
    rawBaseUrl = explicitUrl;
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
  const helper = firstNonEmpty(env.MODELWARDEN_CLIENT_KEY_HELPER);
  if (explicitKey) {
    keySource = { kind: "static", value: explicitKey, origin: "MODELWARDEN_CLIENT_API_KEY" };
  } else if (helper) {
    keySource = {
      kind: "helper",
      command: helper,
      ttlSeconds: helperTtlSeconds(env.MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS),
      cacheDir: stateRoot(env, platform),
    };
  } else if (discovery.baseUrl && discovery.baseUrl === baseUrl) {
    keySource = discoveryKeySource(discovery, platform, control);
  } else {
    keySource = { kind: "none" };
  }
  const settings = { baseUrl, addressSource, failOpen, sendContext, sendHostIdentity, keySource, notes };
  SNAPSHOT_DETAILS.set(settings, {
    rawBaseUrl,
    source:
      addressSource === "MODELWARDEN_BASE_URL"
        ? "explicit"
        : addressSource === "discovery file"
          ? "discovery"
          : addressSource === "packaged default"
            ? "packaged"
            : "built-in",
  });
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

export function displayProxyAddress(settings) {
  try {
    const url = new URL(SETTINGS_META.get(settings)?.baseUrl ?? settings.baseUrl);
    const value = `${url.protocol}//${url.hostname}${url.port ? `:${url.port}` : ""}`;
    const key = settings.keySource?.kind === "static" ? settings.keySource.value : "";
    return key && value.includes(key) ? "the configured proxy" : value;
  } catch {
    return "the configured proxy";
  }
}

function currentSettings(settings) {
  const meta = SETTINGS_META.get(settings);
  if (!meta || settings.baseUrl !== meta.baseUrl) throw new DestinationError("untrusted_settings");
  let fresh;
  try {
    fresh = resolveSettingsSnapshot(meta.env, meta.options);
  } catch {
    throw new DestinationError("address_unavailable");
  }
  if (fresh.baseUrl !== meta.baseUrl) throw new DestinationError("address_changed");
  return { meta, fresh, details: SNAPSHOT_DETAILS.get(fresh) };
}

function authorizePlan(plan, credential = false) {
  if (!plan || plan.url.href !== plan.href) throw new DestinationError("untrusted_request");
  if (!DESTINATION_GUARD_ACTIVE) return plan.settings;
  const { fresh, details } = currentSettings(plan.settings);
  const destination = inspectDestination(details.rawBaseUrl, plan.url);
  const urlCredential = plan.url.username !== "" || plan.url.password !== "";
  const result = destinationPolicy({
    raw: details.rawBaseUrl,
    destination,
    source: details.source,
    credential: credential || plan.credential || urlCredential || fresh.keySource.kind !== "none",
    discovery: details.source === "discovery" ? details.rawBaseUrl : null,
    discoveryCurrent: details.source === "discovery",
    control: plan.control,
  });
  if (!result.allow) throw new DestinationError(result.reason);
  plan.settings.addressSource = fresh.addressSource;
  plan.settings.keySource = fresh.keySource;
  plan.settings.notes = fresh.notes;
  return fresh;
}

export function prepareRequest(settings, apiPath, { control = false, credential = false } = {}) {
  const meta = SETTINGS_META.get(settings);
  if (
    !meta ||
    typeof apiPath !== "string" ||
    (apiPath !== "" && !apiPath.startsWith("/")) ||
    /[?#\\]/.test(apiPath)
  ) {
    throw new DestinationError("untrusted_request");
  }
  let url;
  try {
    url = new URL(meta.baseUrl);
  } catch {
    throw new DestinationError("invalid_destination");
  }
  if (apiPath !== "") {
    if (meta.baseUrl.includes("#")) url.hash = `${url.hash.slice(1)}${apiPath}`;
    else if (meta.baseUrl.includes("?")) url.search = `${url.search.slice(1)}${apiPath}`;
    else url.pathname = `${url.pathname.replace(/\/$/, "")}${apiPath}`;
  }
  const plan = {
    settings,
    url,
    href: url.href,
    credential: Boolean(credential),
    control: Boolean(control || meta.options.control),
  };
  authorizePlan(plan);
  const requestCap = Object.freeze({});
  REQUEST_PLANS.set(requestCap, plan);
  return requestCap;
}

function suppliedCredential(options) {
  try {
    let object = options;
    for (let depth = 0; object && depth < 16; depth += 1, object = Object.getPrototypeOf(object)) {
      const descriptor = Object.getOwnPropertyDescriptor(object, "apiKey");
      if (descriptor) {
        return Boolean(descriptor.get) || (descriptor.value !== undefined && descriptor.value !== null && descriptor.value !== "");
      }
    }
    return object !== null && object !== undefined;
  } catch {
    return true;
  }
}

/**
 * Display-only machine and workspace identity (never verdict inputs).
 * `host` comes from os.hostname(); `project_dir` is the first workspace root
 * Antigravity reported in `workspacePaths`.
 */
export function hostIdentity(input, { hostname = () => os.hostname() } = {}) {
  const identity = {};
  try {
    const host = firstNonEmpty(hostname());
    if (host) identity.host = host;
  } catch {
    // No host name: the call is still checked, just without one.
  }
  if (Array.isArray(input?.workspacePaths)) {
    const first = input.workspacePaths.find((entry) => typeof entry === "string" && entry.trim() !== "");
    if (first) identity.project_dir = first.trim();
  }
  return identity;
}

/** Optional requested hold duration from MODELWARDEN_HOLD_SECS, clamped to [10, 540]. */
export function requestedHoldSeconds(env = process.env) {
  const text = firstNonEmpty(env.MODELWARDEN_HOLD_SECS);
  if (!text) return undefined;
  const raw = Number.parseInt(text, 10);
  if (!Number.isFinite(raw)) return undefined;
  return Math.min(Math.max(raw, MIN_HOLD_SECS), MAX_HOLD_SECS);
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

export function dropHelperCache(keySource) {
  if (keySource?.kind !== "helper" || !keySource.cacheDir) return;
  rmSync(path.join(keySource.cacheDir, KEY_CACHE_FILE), { force: true });
}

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

export async function obtainClientKey(
  settings,
  { refresh = false, cacheOnly = false, now = Date.now(), runHelper = runKeyHelper, target } = {},
) {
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
      if (cacheOnly) return null;
      const token = await runHelper(source.command);
      writeHelperCache(source, token, now);
      return token;
    }
    default:
      return "";
  }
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

export function unreachableKind(error) {
  if (!error || typeof error !== "object") return undefined;
  if (error.code === "ECONNREFUSED") return "refused";
  if (error.mwConnectTimeout === true) return "connect_timeout";
  return undefined;
}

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
    const timeoutMs =
      Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
        ? configuredTimeoutMs
        : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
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
          // ignore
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

export function explainDetails(details, baseUrl) {
  if (!details || typeof details !== "object") return { summary: undefined, link: undefined };
  const label = (value) => (typeof value === "string" && DETAIL_LABEL.test(value) ? value : undefined);
  const heuristic = label(details.heuristic);
  const action = label(details.judge_action);
  const risk = label(details.judge_risk);
  const reasoning = typeof details.reasoning === "string" ? boundedReason(details.reasoning, 300) : "";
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
        link = `${url.origin}${url.pathname.replace(/\/+$/, "")}${details.audit_url}`;
      }
    } catch {
      // ignore
    }
  }
  return { summary: parts.length > 0 ? parts.join("; ") : undefined, link };
}

export function wellFormed(text) {
  const value = String(text);
  return typeof value.toWellFormed === "function"
    ? value.toWellFormed()
    : value.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\uFFFD");
}

export function cutText(text, limit, marker = "\u2026") {
  const safe = wellFormed(text);
  if (safe.length <= limit) return safe;
  let end = Math.max(0, limit);
  const last = safe.charCodeAt(end - 1);
  if (end > 0 && last >= 0xd800 && last <= 0xdbff) end -= 1;
  return `${safe.slice(0, end)}${marker}`;
}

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

function whole(text) {
  return wellFormed(text);
}

// ---------------------------------------------------------------------------
// Record escaping & Antigravity transcript context extraction
// ---------------------------------------------------------------------------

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

export const CONTEXT_RECORDS_MARK = "escaped-v2";
export const CONTEXT_LATEST_REQUESTS_MARK = "1";

const TOOL_NAME = /^[A-Za-z0-9_.:-]{1,120}$/;

function recordName(name) {
  return typeof name === "string" && TOOL_NAME.test(name) ? name : "tool";
}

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
    range(start, end) {
      const from = Math.max(0, Math.min(size, start));
      const to = Math.max(from, Math.min(size, end));
      const buffer = Buffer.alloc(to - from);
      if (to > from) readSync(fd, buffer, 0, to - from, from);
      return buffer;
    },
  };
}

function bufferTailLines(buffer, truncated) {
  const lines = buffer.toString("utf8").split("\n");
  if (truncated) lines.shift(); // first line is partial
  return lines;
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
 * Extract the user's own words from an Antigravity USER_INPUT content block.
 * Antigravity wraps explicit requests in `<USER_REQUEST>...</USER_REQUEST>`
 * followed by `<ADDITIONAL_METADATA>...</ADDITIONAL_METADATA>`.
 */
export function unwrapUserRequest(raw) {
  if (typeof raw !== "string") return "";
  const match = /<USER_REQUEST>\s*([\s\S]*?)\s*<\/USER_REQUEST>/.exec(raw);
  if (match) return match[1].trim();
  const stripped = raw
    .replace(/<CONTEXT_SUMMARY>[\s\S]*?<\/CONTEXT_SUMMARY>/g, "")
    .replace(/<ADDITIONAL_METADATA>[\s\S]*?<\/ADDITIONAL_METADATA>/g, "")
    .trim();
  return stripped;
}

// Optional user-configured workspace wake and relay patterns (default empty / inert).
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

const IGNORED_SLASH_COMMANDS = new Set([
  "compact",
  "clear",
  "help",
  "exit",
  "quit",
  "reset",
  "new",
  "status",
  "model",
  "theme",
  "settings",
  "logout",
  "login",
  "artifact",
  "copy",
  "cost",
  "doctor",
  "bug",
  "memory",
  "permissions",
  "mcp",
  "hooks",
  "skills",
  "plugins",
  "init",
  "modelwarden",
  "modelwarden-on",
  "modelwarden-off",
  "modelwarden-audit",
  "modelwarden-heuristics-only",
  "modelwarden-offline",
  "modelwarden-status",
]);

/**
 * Drop pure harness/session-control slash commands (and ModelWarden's own
 * mode switches) from Judge context, while preserving prompt-bearing slash
 * commands such as `/goal <instructions>`, `/plan <task>`, `/boost <task>`,
 * `/teamwork <task>`, etc.
 */
export function isIgnoredSlashCommand(text) {
  if (typeof text !== "string") return true;
  const trimmed = text.trim();
  if (!trimmed.startsWith("/")) return false;
  const match = /^\/([A-Za-z][\w:-]*)(?:\s+([\s\S]*))?$/.exec(trimmed);
  if (!match) return false;
  const cmd = match[1].toLowerCase();
  const rest = (match[2] ?? "").trim();
  if (cmd.startsWith("modelwarden")) return true;
  if (rest === "") return true;
  return IGNORED_SLASH_COMMANDS.has(cmd);
}

/**
 * Parse a user-authored `/goal ...` or `/goal cancel|clear|stop` directive
 * from raw user input. Returns `{ action: "set", goal }` or
 * `{ action: "clear" }` or `undefined` for ordinary prompts.
 */
export function parseSessionGoalDirective(rawInput) {
  if (typeof rawInput !== "string") return undefined;
  const text = unwrapUserRequest(rawInput).trim();
  if (text === "") return undefined;
  const goalMatch = /^\/goal(?:\s+([\s\S]*))?$/i.exec(text);
  if (goalMatch) {
    let body = (goalMatch[1] ?? "").trim();
    if (body.endsWith("/goal")) {
      body = body.slice(0, -"/goal".length).trim();
    }
    if (body === "") return undefined;
    if (/^(?:cancel|clear|stop|end|off|reset|drop|abort|done)$/i.test(body)) {
      return { action: "clear" };
    }
    return { action: "set", goal: body };
  }
  if (/^(?:cancel|clear|stop|end|drop|abandon|abort)\s+(?:the\s+)?(?:active\s+|current\s+)?goal[.!]?$/i.test(text)) {
    return { action: "clear" };
  }
  return undefined;
}

const ASK_QUESTION_ANSWER_RE =
  /^Created At:[^\n]*\nCompleted At:[^\n]*\nDuration:[^\n]*\n((?:A\d+:[\s\S]*))$/;

function extractAskQuestionAnswer(entry) {
  if (!entry || entry.type !== "GENERIC" || entry.status === "ERROR") return undefined;
  if (typeof entry.content !== "string") return undefined;
  const match = ASK_QUESTION_ANSWER_RE.exec(entry.content.trim());
  if (!match) return undefined;
  const answers = match[1].trim();
  if (answers === "") return undefined;
  return `[User answer to ask_question]\n${answers}`;
}

function isUserWords(message) {
  return message.role === "user" && !isWakeLine(message.content) && !isAgentRelay(message.content);
}

/**
 * Parse Antigravity JSONL transcript lines (`transcript_full.jsonl` or
 * `transcript.jsonl`) into ModelWarden user/assistant messages.
 *
 * - `USER_INPUT` (non-SYSTEM) becomes a `user` message (unwrapped & escaped),
 *   keeping prompt-bearing slash commands like `/goal ...`.
 * - `PLANNER_RESPONSE` becomes an `assistant` message from its visible
 *   `content` and `tool_calls` (canonicalized as `[tool call NAME: JSON]`).
 *   `thinking` is never sent.
 * - `GENERIC` steps corresponding directly to an `ask_question` UI tool call
 *   in the immediately preceding `PLANNER_RESPONSE` contribute their user
 *   answers (`A1: ...`) as a `user` message; every other `GENERIC` tool
 *   result, `SYSTEM_MESSAGE`, and `CHECKPOINT` is dropped so command output,
 *   file contents and system prompts never enter user context.
 */
export function parseAgyTranscriptLines(lines) {
  const messages = [];
  let pendingToolNames = [];
  for (const line of lines) {
    if (line.trim() === "") continue;
    let entry;
    try {
      entry = JSON.parse(line);
    } catch {
      continue;
    }
    if (!entry || typeof entry !== "object") continue;

    if (entry.type === "USER_INPUT" && entry.source !== "SYSTEM") {
      pendingToolNames = [];
      const text = unwrapUserRequest(entry.content);
      if (text !== "" && !isIgnoredSlashCommand(text)) {
        messages.push({ role: "user", content: whole(escapeRecords(text)) });
      }
      continue;
    }

    if (entry.type === "PLANNER_RESPONSE") {
      pendingToolNames = Array.isArray(entry.tool_calls)
        ? entry.tool_calls.map((call) => (call && typeof call.name === "string" ? call.name : ""))
        : [];
      const parts = [];
      if (typeof entry.content === "string" && entry.content.trim() !== "") {
        parts.push(escapeRecords(entry.content.trim()));
      }
      if (Array.isArray(entry.tool_calls)) {
        for (const call of entry.tool_calls) {
          if (!call || typeof call.name !== "string" || call.name === "") continue;
          const mapped = canonicalizeToolCall(call);
          const input = escapeRecords(JSON.stringify(mapped.input ?? {}));
          parts.push(`[tool call ${recordName(mapped.name)}: ${input}]`);
        }
      }
      if (parts.length > 0) {
        messages.push({ role: "assistant", content: whole(parts.join("\n")) });
      }
      continue;
    }

    if (entry.type === "GENERIC") {
      if (
        pendingToolNames.includes("ask_question") &&
        pendingToolNames.every((name) => isHarnessOnlyTool(name))
      ) {
        const answer = extractAskQuestionAnswer(entry);
        if (answer !== undefined) {
          messages.push({ role: "user", content: whole(escapeRecords(answer)) });
          const idx = pendingToolNames.indexOf("ask_question");
          if (idx >= 0) pendingToolNames.splice(idx, 1);
        }
      }
    }
  }
  return messages;
}

function recentContext(source, { tailBytes, scanBytes, maxMessages = Infinity, earlierUsers = 0 }) {
  const tailBuf = source.tail(tailBytes);
  const tailMessages = parseAgyTranscriptLines(bufferTailLines(tailBuf, tailBytes < source.size));
  const recent = maxMessages < 1 ? [] : tailMessages.slice(-maxMessages);
  const readOlderMessages = () => {
    if (source.size <= tailBytes || scanBytes <= tailBytes) return undefined;
    const olderLines = olderLinesBeforeTail(source, tailBytes, scanBytes, tailBuf).filter((line) =>
      line.includes("USER_INPUT"),
    );
    return parseAgyTranscriptLines(olderLines);
  };
  if (recent.some(isUserWords)) {
    const before = tailMessages.slice(0, Math.max(0, tailMessages.length - recent.length));
    let earlier = earlierUsers < 1 ? [] : before.filter(isUserWords).slice(-earlierUsers);
    const recentUserCount = recent.filter(isUserWords).length;
    if (earlierUsers > 0 && earlier.length < earlierUsers && recentUserCount + earlier.length < 1 + earlierUsers) {
      const olderMessages = readOlderMessages();
      if (olderMessages !== undefined) {
        const need = Math.min(earlierUsers - earlier.length, 1 + earlierUsers - recentUserCount - earlier.length);
        earlier = [...olderMessages.filter(isUserWords).slice(-need), ...earlier];
      }
    }
    return [...earlier, ...recent];
  }
  if (maxMessages < 1) return recent;
  const wantUsers = 1 + Math.max(0, earlierUsers);
  let users = tailMessages.filter(isUserWords).slice(-wantUsers);
  let olderMessages;
  if (users.length < wantUsers) {
    olderMessages = readOlderMessages();
    if (olderMessages !== undefined) {
      const olderUsers = olderMessages.filter(isUserWords).slice(-(wantUsers - users.length));
      users = [...olderUsers, ...users];
    }
  }
  if (users.length === 0 && !recent.some((message) => message.role === "user")) {
    const notice =
      tailMessages.findLast((message) => message.role === "user") ??
      olderMessages?.findLast((message) => message.role === "user");
    if (notice !== undefined) users = [notice];
  }
  if (users.length === 0) return recent;
  const tailWindow = maxMessages <= 1 ? [] : tailMessages.slice(-(maxMessages - 1));
  return [...users, ...tailWindow];
}

function withRegularFileSource(file, use) {
  let fd;
  try {
    const openFlags = fsConstants.O_RDONLY
      | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(file, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return [];
    return use(fileSource(fd));
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

/**
 * Read Antigravity's conversation context from `transcriptPath`, supplemented
 * by the hook event's `lastUserInput` when the newest user message is not yet
 * flushed to disk (or when the transcript is unavailable).
 * Never sends tool outputs, `thinking`, or the transcript path itself.
 * Returns [] on any problem; context is optional and never fails the hook.
 */
export function readTranscriptContext(
  file,
  {
    lastUserInput,
    tailBytes = TRANSCRIPT_TAIL_BYTES,
    scanBytes = REQUEST_SCAN_BYTES,
    maxMessages = Infinity,
  } = {},
) {
  let messages = [];
  if (typeof file === "string" && file !== "" && path.isAbsolute(file)) {
    try {
      messages = withRegularFileSource(file, (source) =>
        recentContext(source, {
          tailBytes,
          scanBytes,
          maxMessages,
          earlierUsers: CONTEXT_EARLIER_USER_MESSAGES,
        }),
      );
    } catch {
      messages = [];
    }
  }
  const livePrompt = typeof lastUserInput === "string" ? unwrapUserRequest(lastUserInput) : "";
  if (livePrompt !== "" && !isIgnoredSlashCommand(livePrompt)) {
    const escaped = whole(escapeRecords(livePrompt));
    const lastUser = messages.findLast((message) => message.role === "user");
    if (!lastUser || lastUser.content !== escaped) {
      messages = [...messages, { role: "user", content: escaped }];
    }
  }
  return messages;
}

function keptIndexes(messages) {
  const kept = new Set();
  const newest = messages.findLastIndex(isUserWords);
  if (newest >= 0) kept.add(newest);
  return kept;
}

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

// ---------------------------------------------------------------------------
// State directory and per-session hook_budget_ms (T)
// ---------------------------------------------------------------------------

export function stateRoot(env = process.env, platform = process.platform) {
  const data = firstNonEmpty(env.PLUGIN_DATA);
  if (data && (platform === "win32" ? path.win32.isAbsolute(data) : path.posix.isAbsolute(data))) return data;
  const home = firstNonEmpty(env.HOME, env.USERPROFILE);
  if (platform === "win32") {
    const local = firstNonEmpty(env.LOCALAPPDATA);
    return local ? path.win32.join(local, "modelwarden-agy") : "";
  }
  const xdg = firstNonEmpty(env.XDG_STATE_HOME);
  const base = xdg && path.posix.isAbsolute(xdg) ? xdg : home ? path.posix.join(home, ".local", "state") : "";
  return base ? path.posix.join(base, "modelwarden-agy") : "";
}

function stateFile(root, name, platform) {
  return platform === "win32" ? path.win32.join(root, name) : path.posix.join(root, name);
}

export const HOOK_BUDGET_DIR = "hook-budget";
const HOOK_BUDGET_MAX_BYTES = 256;
export const HOOK_BUDGET_MAX_AGE_MS = 7 * 24 * 3_600_000;

export function hookBudgetFile(sessionId, env = process.env, platform = process.platform) {
  if (typeof sessionId !== "string" || sessionId === "") return "";
  const root = stateRoot(env, platform);
  if (!root) return "";
  const digest = createHash("sha256").update(sessionId, "utf8").digest("hex").slice(0, 32);
  return stateFile(stateFile(root, HOOK_BUDGET_DIR, platform), `${digest}.json`, platform);
}

export function readHookBudget(sessionId, env = process.env, platform = process.platform) {
  const file = hookBudgetFile(sessionId, env, platform);
  return file ? readHookBudgetAt(file, platform) : undefined;
}

function readHookBudgetAt(file, platform) {
  let fd;
  try {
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

export function writeHookBudget(sessionId, value, env = process.env, { platform = process.platform, now = Date.now() } = {}) {
  const file = hookBudgetFile(sessionId, env, platform);
  if (!file) return false;
  const pathOf = platform === "win32" ? path.win32 : path.posix;
  return writeHookBudgetFile(pathOf.dirname(file), pathOf.basename(file, ".json"), value, { platform, now });
}

export function writeHookBudgetFile(dir, name, value, { platform = process.platform, now = Date.now() } = {}) {
  const budget = validHookBudget(value);
  const pathOf = platform === "win32" ? path.win32 : path.posix;
  if (
    budget === undefined ||
    typeof dir !== "string" ||
    !pathOf.isAbsolute(dir) ||
    pathOf.basename(dir) !== HOOK_BUDGET_DIR ||
    typeof name !== "string" ||
    !/^[0-9a-f]{32}$/.test(name)
  ) {
    return false;
  }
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
      // ignore
    }
    log(`could not keep the proxy's hook budget (${error.code ?? error.message}); the next call waits the built-in time`);
    return false;
  }
  sweepHookBudgets(dir, now);
  return true;
}

export const HOOK_BUDGET_WRITER =
  'import { join } from "node:path"; import { pathToFileURL } from "node:url"; ' +
  "const [hooks, dir, name, budget] = process.argv.slice(1); " +
  'const { writeHookBudgetFile } = await import(pathToFileURL(join(hooks, "common.mjs")).href); ' +
  "writeHookBudgetFile(dir, name, Number(budget));";

export function keepHookBudgetLater(file, budget) {
  try {
    const env = process.platform === "win32" ? { SystemRoot: process.env.SystemRoot ?? "" } : {};
    const child = spawn(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        HOOK_BUDGET_WRITER,
        "--",
        path.dirname(fileURLToPath(import.meta.url)),
        path.dirname(file),
        path.basename(file, ".json"),
        String(budget),
      ],
      { detached: true, stdio: "ignore", windowsHide: true, env },
    );
    child.on("error", () => {});
    child.unref();
    return true;
  } catch {
    return false;
  }
}

function sweepHookBudgets(dir, now) {
  const names = [];
  let folder;
  try {
    folder = opendirSync(dir);
    for (let entry = folder.readSync(); entry !== null && names.length < 1_000; entry = folder.readSync()) {
      names.push(entry.name);
    }
  } catch {
    // ignore
  } finally {
    try { folder?.closeSync(); } catch { /* ignore */ }
  }
  for (const name of names) {
    if (!/^[0-9a-f]{32}\.json(\.\d+\.\d+\.tmp)?$/.test(name)) continue;
    const file = path.join(dir, name);
    try {
      const stat = lstatSync(file);
      if (stat.isFile() && now - stat.mtimeMs > HOOK_BUDGET_MAX_AGE_MS) unlinkSync(file);
    } catch {
      // ignore
    }
  }
}
