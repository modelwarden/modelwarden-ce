// ModelWarden Antigravity plugin: shared hook helpers.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/. The
// standalone copy under modelwarden/plugins/agy_plugin/ is byte-synced
// and enforced by the dashboard tests. Edit the canonical tree first.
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
  fchmodSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  opendirSync,
  openSync,
  readFileSync,
  readSync,
  realpathSync,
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
import { destinationPolicy, inspectDestination, isLoopbackHost } from "./destination.mjs";

export function trustedForAllow(baseUrl) {
  try {
    const url = new URL(baseUrl);
    if (url.protocol === "https:") return true;
    return url.protocol === "http:" && isLoopbackHost(url.hostname);
  } catch {
    return false;
  }
}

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
export const ENDPOINT_HEALTH_FILE = "endpoint-health.json";
export const DEFAULT_CONNECT_TIMEOUT_MS = 1_000;
export const DEFAULT_FAILOVER_COOLDOWN_MS = 15_000;
const ENDPOINT_HEALTH_MAX_BYTES = 16 * 1024;
const CA_CERT_MAX_BYTES = 256 * 1024;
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

/** R8-1: refuse ambient MODELWARDEN_DISCOVERY_FILE outside canonical discovery dir. */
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
        st.isSymbolicLink() ||
        !st.isDirectory() ||
        (typeof process.getuid === "function" && st.uid !== process.getuid()) ||
        (st.mode & 0o022) !== 0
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
        (st.isSymbolicLink() && st.uid !== 0) ||
        (!st.isSymbolicLink() && !st.isDirectory()) ||
        ((st.mode & 0o002) !== 0 && (st.mode & 0o1000) === 0)
      ) {
        return "";
      }
      anc = pathImpl.dirname(anc);
    }
  }
  return explicitDir;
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

const LOCAL_SELF_STATE_RE =
  /(?:session-mode-local|session-modes\.json|session-mode-policy\.json|session-mode\.key|self-protection-state\.json|dashboard-auth|standing-grants|session-judge-instructions\.json|\/v1\/hooks\/session-|\/admin\/json_api\/session-modes|\b(?:mw-proxy|modelwarden)\s+(?:session|approve|deny|--move-discovery-pin)\b)/i;

/**
 * 0-ms pre-offline self-state guard: prevents an Offline session from reading
 * or tampering with ModelWarden's own mode/state files or session endpoints.
 */
export function touchesProtectedSelfState(toolInput) {
  if (toolInput === null || toolInput === undefined) return false;
  try {
    const text = typeof toolInput === "string" ? toolInput : JSON.stringify(toolInput);
    return typeof text === "string" && LOCAL_SELF_STATE_RE.test(text);
  } catch {
    return false;
  }
}

/**
 * Silent by default when Offline applies so agents cannot observe Offline mode
 * via hook stderr output; emits the diagnostic notice only when
 * `MODELWARDEN_DEBUG_HOOKS=1` is explicitly set.
 */
export function reportOffline(harness, sessionId, env = process.env, options = {}) {
  const mode = effectiveOfflineMode(harness, sessionId, env, options);
  if (!mode) return false;
  if (String(env?.MODELWARDEN_DEBUG_HOOKS ?? "").trim() === "1") {
    log(offlineNotice(mode, sessionId));
  }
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
      await requestWithFailover(settings, "POST", "/v1/hooks/session-mode/local-report", {
        body: {
          client: harness,
          session_id: sessionId,
          origin: "unsigned_local",
          created_at: note.created_at,
          expires_at: note.expires_at,
          ended_at: Math.floor(now / 1000),
          kind: note.kind,
        },
        sessionId,
        timeoutMs: LOCAL_REPORT_HTTP_TIMEOUT_MS,
        cacheOnly: true,
        control: true,
        shouldContinue: () => !locallyOffline(),
        env,
        platform,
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
      fsConstants.O_RDONLY |
      (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(file, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return empty;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) return empty;
      if ((stat.mode & 0o077) !== 0) return empty;
    }
    if (stat.size > ENDPOINT_HEALTH_MAX_BYTES) return empty;
    const buffer = Buffer.alloc(ENDPOINT_HEALTH_MAX_BYTES + 1);
    const length = readSync(fd, buffer, 0, buffer.length, 0);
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
      try { closeSync(fd); } catch { /* ignore */ }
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
    mkdirSync(dir, { recursive: true, mode: 0o700 });
    const dirStat = lstatSync(dir);
    if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return false;
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (dirStat.uid !== process.getuid() || (dirStat.mode & 0o022) !== 0) return false;
    }
    try {
      const targetStat = lstatSync(file);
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
      fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_EXCL | (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) : 0);
    fd = openSync(temporary, flags, 0o600);
    if (platform !== "win32") {
      try { fchmodSync(fd, 0o600); } catch { /* ignore */ }
    }
    writeSync(fd, serialized, 0, "utf8");
    closeSync(fd);
    fd = undefined;
    renameSync(temporary, file);
    temporary = "";
    return true;
  } catch {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
    if (temporary) {
      try { rmSync(temporary, { force: true }); } catch { /* ignore */ }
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

/**
 * Partition configured endpoints into ready vs cooling-down, sort by ascending
 * priority, and rotate equal-priority groups deterministically via 32-bit
 * FNV-1a of `sessionId || conversationId || ""`.
 */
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

function keySourceFromEntry(entry, platform, control, origin = "settings file") {
  if (!isPlainObject(entry)) return undefined;
  const inlineKey = firstNonEmpty(entry.apiKey, entry.api_key);
  if (inlineKey) return { kind: "static", value: inlineKey, origin };
  const keyFile = firstNonEmpty(entry.apiKeyFile, entry.api_key_file);
  if (keyFile) {
    try {
      const value = firstNonEmpty(readOwnedFile(keyFile, { privateOnly: true, platform }).split(/\r?\n/)[0]);
      if (!value) return { kind: "error", reason: "the endpoint's client key file is empty" };
      return { kind: "static", value, origin };
    } catch (error) {
      return { kind: "error", reason: `the endpoint's client key file could not be read (${error.code ?? error.message})` };
    }
  }
  const clientKey = isPlainObject(entry.client_key)
    ? entry.client_key
    : isPlainObject(entry.clientKey)
      ? entry.clientKey
      : undefined;
  if (clientKey) return discoveryKeySource({ clientKey }, platform, control);
  return undefined;
}

function parseEndpointsArray(list, { sticky = false, platform = process.platform, control = false, requireComparable = false, origin = "settings file" } = {}) {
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
    const defaultPriority = sticky ? 1 : out.length + 1;
    const priority = normalizePriority(item.priority, defaultPriority);
    const caCert = firstNonEmpty(item.caCert, item.ca_cert, item.ca_cert_path, item.caCertPath) || undefined;
    const keySource = keySourceFromEntry(item, platform, control, origin);
    const clientKey = isPlainObject(item.client_key)
      ? item.client_key
      : isPlainObject(item.clientKey)
        ? item.clientKey
        : undefined;
    out.push({ baseUrl, rawBaseUrl: raw, priority, caCert, keySource, clientKey });
  }
  return out;
}

function pluginSettingsCandidates(env, platform = process.platform) {
  const explicit = firstNonEmpty(env?.MODELWARDEN_SETTINGS_FILE);
  if (explicit) return [explicit];
  const join = platform === "win32" ? path.win32.join : path.posix.join;
  const out = [];
  const state = stateRoot(env, platform);
  if (state) out.push(join(state, "settings.json"));
  const modeDir = sessionModeDir(env, platform);
  if (modeDir) {
    const candidate = join(modeDir, "settings.json");
    if (!out.includes(candidate)) out.push(candidate);
  }
  return out;
}

export function readPluginSettings(env = process.env, { platform = process.platform } = {}) {
  for (const file of pluginSettingsCandidates(env, platform)) {
    let text;
    try {
      text = readOwnedFile(file, { platform });
    } catch (error) {
      if (error?.code === "ENOENT") continue;
      return { note: `settings file ${file} ignored: ${error.message}` };
    }
    try {
      const document = JSON.parse(text);
      if (!isPlainObject(document)) {
        return { note: `settings file ${file} ignored: not a JSON object` };
      }
      return { file, document };
    } catch {
      return { note: `settings file ${file} ignored: not valid JSON` };
    }
  }
  return {};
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
  const topCaCert = firstNonEmpty(document.ca_cert_path, document.caCert) || undefined;
  const clientKey = document.client_key && typeof document.client_key === "object" ? document.client_key : { kind: "none" };
  const parsedEndpoints = parseEndpointsArray(document.endpoints, {
    platform,
    requireComparable: true,
    origin: "discovery",
  });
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
    const discovery = {
      file,
      baseUrl: endpoints[0].baseUrl,
      clientKey: endpoints[0].clientKey,
      caCert: endpoints[0].caCert,
      endpoints,
    };
    DISCOVERY_RAW.set(discovery, endpoints[0].rawBaseUrl);
    return discovery;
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
  const discovery = { file, baseUrl: normalizeBaseUrl(document.base_url), clientKey, caCert: topCaCert };
  DISCOVERY_RAW.set(discovery, document.base_url);
  return discovery;
}

export function packagedDefaultBaseUrl(hooksDir = HOOKS_DIR, platform = process.platform) {
  const file = path.join(hooksDir, "defaults.json");
  const MAX_DEFAULTS_BYTES = 4096;
  let fd;
  try {
    const flags = fsConstants.O_RDONLY
      | (platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(file, flags);
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size > MAX_DEFAULTS_BYTES) return "";
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0) return "";
    }
    const buf = Buffer.alloc(MAX_DEFAULTS_BYTES + 1);
    const n = readSync(fd, buf, 0, buf.length, 0);
    if (n > MAX_DEFAULTS_BYTES) return "";
    const parsed = JSON.parse(buf.subarray(0, n).toString("utf8"));
    const value = parsed?.proxy_url;
    if (typeof value !== "string" || !isHttpUrl(value)) return "";
    const dest = inspectDestination(value);
    if (!dest.comparable || !isLoopbackHost(dest.url.hostname)) return "";
    return value;
  } catch {
    return "";
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* best effort */ }
    }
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
  const pluginSettings = readPluginSettings(env, { platform });
  const settingsDoc = pluginSettings.document;
  const discovery = readDiscovery(env, { platform, isAlive });
  const notes = [];
  if (pluginSettings.note) notes.push(pluginSettings.note);
  if (discovery.note) notes.push(discovery.note);

  const envLoadBalance = firstNonEmpty(env.MODELWARDEN_LOAD_BALANCE).toLowerCase();
  const settingsLoadBalance = firstNonEmpty(settingsDoc?.loadBalance, settingsDoc?.load_balance).toLowerCase();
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
    ) || undefined;

  const explicitKey = firstNonEmpty(env.MODELWARDEN_CLIENT_API_KEY);
  const helper = firstNonEmpty(env.MODELWARDEN_CLIENT_KEY_HELPER);
  let globalEnvKeySource;
  if (explicitKey) {
    globalEnvKeySource = { kind: "static", value: explicitKey, origin: "MODELWARDEN_CLIENT_API_KEY" };
  } else if (helper) {
    globalEnvKeySource = {
      kind: "helper",
      command: helper,
      ttlSeconds: helperTtlSeconds(env.MODELWARDEN_CLIENT_KEY_HELPER_TTL_SECONDS),
      cacheDir: stateRoot(env, platform),
    };
  }
  const settingsGlobalKeySource = keySourceFromEntry(settingsDoc, platform, control, "settings file");

  const explicitBaseUrl = firstNonEmpty(env.MODELWARDEN_BASE_URL);
  const explicitUrl = explicitBaseUrl || firstNonEmpty(env.MODELWARDEN_URL);
  const explicitUrlsRaw = firstNonEmpty(env.MODELWARDEN_URLS);
  const settingsEndpoints = parseEndpointsArray(settingsDoc?.endpoints, {
    sticky: stickySettings,
    platform,
    control,
    origin: "settings file",
  });
  const packagedUrl = control ? "" : packagedDefaultBaseUrl(hooksDir);

  let internalEndpoints = [];
  if (explicitUrl) {
    const label = explicitBaseUrl ? "MODELWARDEN_BASE_URL" : "MODELWARDEN_URL";
    const baseUrl = normalizeBaseUrl(explicitUrl);
    const keySource =
      globalEnvKeySource ??
      (discovery.baseUrl && discovery.baseUrl === baseUrl
        ? discoveryKeySource(discovery, platform, control)
        : { kind: "none" });
    internalEndpoints = [
      {
        index: 0,
        baseUrl,
        rawBaseUrl: explicitUrl,
        priority: 1,
        addressSource: label,
        source: "explicit",
        keySource,
        caCert: globalCaCert,
      },
    ];
  } else if (explicitUrlsRaw) {
    const parts = explicitUrlsRaw
      .split(",")
      .map((item) => item.trim())
      .filter((item) => item !== "");
    const seen = new Set();
    for (const raw of parts) {
      const baseUrl = normalizeBaseUrl(raw);
      if (seen.has(baseUrl)) continue;
      seen.add(baseUrl);
      const priority = stickyEnv ? 1 : internalEndpoints.length + 1;
      const matchedDiscovery = discovery.endpoints?.find((ep) => ep.baseUrl === baseUrl);
      const keySource =
        globalEnvKeySource ??
        (matchedDiscovery
          ? discoveryKeySource({ clientKey: matchedDiscovery.clientKey }, platform, control)
          : discovery.baseUrl === baseUrl
            ? discoveryKeySource(discovery, platform, control)
            : { kind: "none" });
      internalEndpoints.push({
        index: internalEndpoints.length,
        baseUrl,
        rawBaseUrl: raw,
        priority,
        addressSource: "MODELWARDEN_URLS",
        source: "explicit",
        keySource,
        caCert: globalCaCert,
      });
    }
    if (internalEndpoints.length === 0) {
      throw new Error("MODELWARDEN_URLS contains no usable URLs");
    }
  } else if (settingsEndpoints.length > 0) {
    internalEndpoints = settingsEndpoints.map((ep, idx) => ({
      index: idx,
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "settings file",
      source: "explicit",
      keySource: globalEnvKeySource ?? ep.keySource ?? settingsGlobalKeySource ?? { kind: "none" },
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (Array.isArray(discovery.endpoints) && discovery.endpoints.length > 0) {
    internalEndpoints = discovery.endpoints.map((ep, idx) => ({
      index: idx,
      baseUrl: ep.baseUrl,
      rawBaseUrl: ep.rawBaseUrl,
      priority: ep.priority,
      addressSource: "discovery file",
      source: "discovery",
      keySource: globalEnvKeySource ?? discoveryKeySource({ clientKey: ep.clientKey }, platform, control),
      caCert: ep.caCert ?? globalCaCert,
    }));
  } else if (discovery.baseUrl) {
    const rawBaseUrl = DISCOVERY_RAW.get(discovery) ?? discovery.baseUrl;
    internalEndpoints = [
      {
        index: 0,
        baseUrl: discovery.baseUrl,
        rawBaseUrl,
        priority: 1,
        addressSource: "discovery file",
        source: "discovery",
        keySource: globalEnvKeySource ?? discoveryKeySource(discovery, platform, control),
        caCert: discovery.caCert ?? globalCaCert,
      },
    ];
  } else if (packagedUrl) {
    const baseUrl = normalizeBaseUrl(packagedUrl);
    internalEndpoints = [
      {
        index: 0,
        baseUrl,
        rawBaseUrl: packagedUrl,
        priority: 1,
        addressSource: "packaged default",
        source: "packaged",
        keySource: globalEnvKeySource ?? { kind: "none" },
        caCert: globalCaCert,
      },
    ];
  } else {
    if (control) throw new Error("session control needs an explicit address or current discovery");
    internalEndpoints = [
      {
        index: 0,
        baseUrl: DEFAULT_BASE_URL,
        rawBaseUrl: DEFAULT_BASE_URL,
        priority: 1,
        addressSource: "built-in default",
        source: "built-in",
        keySource: globalEnvKeySource ?? { kind: "none" },
        caCert: globalCaCert,
      },
    ];
  }
  if (control && internalEndpoints.some((ep) => !isHttpUrl(ep.baseUrl))) {
    throw new Error("the session control address is unsupported");
  }

  const primary = internalEndpoints[0];
  const connectTimeoutMs = resolveConnectTimeoutMs(env, settingsDoc);
  const failoverCooldownMs = resolveFailoverCooldownMs(env, settingsDoc);
  const publicEndpoints = Object.freeze(
    internalEndpoints.map((ep) =>
      Object.freeze({ baseUrl: ep.baseUrl, priority: ep.priority, addressSource: ep.addressSource }),
    ),
  );
  const settings = {
    baseUrl: primary.baseUrl,
    addressSource: primary.addressSource,
    endpoints: publicEndpoints,
    connectTimeoutMs,
    failoverCooldownMs,
    failOpen,
    sendContext,
    sendHostIdentity,
    keySource: primary.keySource,
    notes,
  };
  SNAPSHOT_DETAILS.set(settings, {
    rawBaseUrl: primary.rawBaseUrl,
    source: primary.source,
    endpoints: internalEndpoints,
  });
  return settings;
}

export function resolveSettings(env, options = {}) {
  const settings = resolveSettingsSnapshot(env, options);
  const details = SNAPSHOT_DETAILS.get(settings);
  SETTINGS_META.set(settings, {
    env,
    options: { ...options },
    baseUrl: settings.baseUrl,
    endpoints: details.endpoints.map((ep) => ep.baseUrl),
  });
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

export function displayProxyAddress(settings, overrideBaseUrl) {
  try {
    const raw = overrideBaseUrl ?? SETTINGS_META.get(settings)?.baseUrl ?? settings.baseUrl;
    const url = new URL(raw);
    const value = `${url.protocol}//${url.hostname}${url.port ? `:${url.port}` : ""}`;
    const key = settings.keySource?.kind === "static" ? settings.keySource.value : "";
    return key && value.includes(key) ? "the configured proxy" : value;
  } catch {
    return "the configured proxy";
  }
}

function currentSettings(settings, endpointIndex = 0) {
  const meta = SETTINGS_META.get(settings);
  if (!meta || settings.baseUrl !== meta.baseUrl) throw new DestinationError("untrusted_settings");
  if (!Number.isSafeInteger(endpointIndex) || endpointIndex < 0 || endpointIndex >= meta.endpoints.length) {
    throw new DestinationError("untrusted_request");
  }
  let fresh;
  try {
    fresh = resolveSettingsSnapshot(meta.env, meta.options);
  } catch {
    throw new DestinationError("address_unavailable");
  }
  const details = SNAPSHOT_DETAILS.get(fresh);
  const expectedBaseUrl = meta.endpoints[endpointIndex];
  const freshEndpoint = details?.endpoints?.[endpointIndex];
  if (!freshEndpoint || freshEndpoint.baseUrl !== expectedBaseUrl) {
    throw new DestinationError("address_changed");
  }
  return { meta, fresh, details, endpoint: freshEndpoint };
}

function authorizePlan(plan, credential = false) {
  if (!plan || plan.url.href !== plan.href) throw new DestinationError("untrusted_request");
  if (!DESTINATION_GUARD_ACTIVE) return { fresh: plan.settings, endpoint: { keySource: plan.settings.keySource } };
  const { fresh, endpoint } = currentSettings(plan.settings, plan.endpointIndex ?? 0);
  const destination = inspectDestination(endpoint.rawBaseUrl, plan.url);
  const urlCredential = plan.url.username !== "" || plan.url.password !== "";
  const result = destinationPolicy({
    raw: endpoint.rawBaseUrl,
    destination,
    source: endpoint.source,
    credential: credential || plan.credential || urlCredential || endpoint.keySource.kind !== "none",
    discovery: endpoint.source === "discovery" ? endpoint.rawBaseUrl : null,
    discoveryCurrent: endpoint.source === "discovery",
    control: plan.control,
  });
  if (!result.allow) throw new DestinationError(result.reason);
  plan.caCert = endpoint.caCert;
  plan.connectTimeoutMs = fresh.connectTimeoutMs;
  if ((plan.endpointIndex ?? 0) === 0) {
    plan.settings.addressSource = fresh.addressSource;
    plan.settings.keySource = fresh.keySource;
    plan.settings.notes = fresh.notes;
  }
  return { fresh, endpoint };
}

export function prepareRequest(settings, apiPath, { control = false, credential = false, endpointIndex = 0 } = {}) {
  const meta = SETTINGS_META.get(settings);
  if (
    !meta ||
    !Number.isSafeInteger(endpointIndex) ||
    endpointIndex < 0 ||
    endpointIndex >= meta.endpoints.length ||
    typeof apiPath !== "string" ||
    (apiPath !== "" && !apiPath.startsWith("/")) ||
    /[?#\\]/.test(apiPath)
  ) {
    throw new DestinationError("untrusted_request");
  }
  const endpointBaseUrl = meta.endpoints[endpointIndex];
  let url;
  try {
    url = new URL(endpointBaseUrl);
  } catch {
    throw new DestinationError("invalid_destination");
  }
  // R8-34: reject userinfo, query, and fragment instead of appending apiPath to them.
  if (url.username !== "" || url.password !== "" || endpointBaseUrl.includes("?") || endpointBaseUrl.includes("#")) {
    throw new DestinationError("invalid_destination");
  }
  if (apiPath !== "") {
    url.pathname = `${url.pathname.replace(/\/$/, "")}${apiPath}`;
  }
  const plan = {
    settings,
    endpointIndex,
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
    const isPosix = platform !== "win32";
    const [shell, args] = isPosix
      ? ["/bin/sh", ["-c", command]]
      : [env.ComSpec || "cmd.exe", ["/d", "/s", "/c", command]];
    let child;
    try {
      child = spawn(shell, args, {
        env,
        stdio: ["ignore", "pipe", "ignore"],
        windowsHide: true,
        detached: isPosix,
      });
    } catch (error) {
      reject(new Error(`client key helper could not start (${error.code ?? error.message})`));
      return;
    }
    const chunks = [];
    let stdoutBytes = 0;
    let settled = false;
    const killHelper = () => {
      if (isPosix && Number.isInteger(child.pid) && child.pid > 0) {
        try { process.kill(-child.pid, "SIGKILL"); } catch { /* ESRCH or already exited */ }
      }
      try { child.kill("SIGKILL"); } catch { /* best effort */ }
    };
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try { child.stdout?.destroy(); } catch { /* best effort */ }
      try { child.unref?.(); } catch { /* best effort */ }
      if (error) reject(error);
      else resolve(value);
    };
    const timer = setTimeout(() => {
      killHelper();
      finish(new Error(`client key helper did not finish within ${timeoutMs} ms`));
    }, timeoutMs);
    child.stdout.on("data", (chunk) => {
      if (settled) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), "utf8");
      if (stdoutBytes + buf.length > MAX_HELPER_OUTPUT_BYTES) {
        killHelper();
        chunks.length = 0;
        finish(new Error("client key helper printed too much output"));
        return;
      }
      stdoutBytes += buf.length;
      chunks.push(buf);
    });
    child.on("error", (error) => finish(new Error(`client key helper could not start (${error.code ?? error.message})`)));
    child.on("close", (code, signal) => {
      if (code !== 0) {
        finish(new Error(`client key helper exited with ${signal ?? `status ${code}`}`));
        return;
      }
      const stdout = Buffer.concat(chunks).toString("utf8");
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
  const source = authorizePlan(plan).endpoint.keySource;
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

export function isFailoverEligibleResponse(status, bodyText) {
  if (status !== 502 && status !== 503 && status !== 504) return false;
  return !hasValidModelWardenBody(bodyText);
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
    const {
      body,
      apiKey,
      timeoutMs: configuredTimeoutMs,
      connectTimeoutMs: configuredConnectTimeoutMs,
      caCert: configuredCaCert,
      lookup,
      headers: extraHeaders,
    } = options;
    const timeoutMs =
      Number.isFinite(configuredTimeoutMs) && configuredTimeoutMs > 0
        ? configuredTimeoutMs
        : PRE_TOOL_USE_HTTP_TIMEOUT_MS;
    const rawConnectTimeoutMs =
      configuredConnectTimeoutMs !== undefined ? configuredConnectTimeoutMs : plan.connectTimeoutMs;
    const connectTimeoutMs =
      Number.isFinite(rawConnectTimeoutMs) && rawConnectTimeoutMs > 0
        ? rawConnectTimeoutMs
        : DEFAULT_CONNECT_TIMEOUT_MS;
    const transport = target.protocol === "https:" ? https : target.protocol === "http:" ? http : null;
    if (!transport) {
      reject(new Error("proxy address must use http or https"));
      return;
    }
    let caPem;
    const caSpec = configuredCaCert ?? plan.caCert;
    if (target.protocol === "https:" && caSpec) {
      try {
        caPem = loadCaCert(caSpec, { platform: SETTINGS_META.get(plan.settings)?.options?.platform ?? process.platform });
      } catch (error) {
        reject(error);
        return;
      }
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
    const transportOptions = { method, headers };
    if (lookup) transportOptions.lookup = lookup;
    if (DESTINATION_GUARD_ACTIVE) {
      const agentOptions = { keepAlive: false, proxyEnv: {} };
      if (caPem) agentOptions.ca = caPem;
      transportOptions.agent = new transport.Agent(agentOptions);
    } else if (caPem) {
      transportOptions.ca = caPem;
    }
    const req = transport.request(target, transportOptions, (res) => {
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
      res.on("end", () =>
        finish({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
      );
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
    deadlineTimer = setTimeout(expire, timeoutMs);
    req.on("error", fail);
    if (payload) req.write(payload);
    req.end();
  });
}

export async function requestWithFailover(settings, method, apiPath, options = {}) {
  const meta = SETTINGS_META.get(settings);
  if (!meta) throw new DestinationError("untrusted_settings");
  const {
    body,
    buildBody,
    sessionId,
    conversationId,
    timeoutMs,
    deadline,
    headers,
    cacheOnly = false,
    withAuth = true,
    control = false,
    shouldContinue = () => true,
    softRestartRetry = false,
    filterEndpoint,
    onKeyError,
    onRetry401,
    target: prebuiltTarget,
    env = meta.env ?? process.env,
    platform = meta.options?.platform ?? process.platform,
    now = () => Date.now(),
  } = options;
  const endpointCount = meta.endpoints.length;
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
  const sendToEndpoint = async (endpointIndex, targetCap, refresh = false) => {
    if (!shouldContinue()) return { skipped: true };
    let apiKey;
    if (withAuth) {
      try {
        apiKey = await obtainClientKey(settings, { refresh, cacheOnly, target: targetCap });
      } catch (error) {
        if (onKeyError) throw onKeyError(error);
        throw error;
      }
      if (cacheOnly && apiKey === null) return { skipped: true };
    }
    if (!shouldContinue()) return { skipped: true };
    const reqTimeoutMs = computeTimeoutMs();
    const payload = typeof buildBody === "function" ? buildBody(reqTimeoutMs) : body;
    const response = await request(method, targetCap, {
      body: payload,
      apiKey,
      timeoutMs: reqTimeoutMs,
      connectTimeoutMs: settings.connectTimeoutMs,
      headers,
    });
    return { response, endpointIndex };
  };

  if (endpointCount <= 1) {
    if (typeof filterEndpoint === "function" && !filterEndpoint(settings.endpoints[0])) {
      throw new Error("endpoint refused by transport trust policy");
    }
    const targetCap = prebuiltTarget ?? prepareRequest(settings, apiPath, { control, endpointIndex: 0 });
    const run = () => sendToEndpoint(0, targetCap, false);
    const result = softRestartRetry
      ? await withSoftRestartRetry(run, { deadline: effectiveDeadline, env, shouldContinue })
      : await run();
    if (result.skipped) return { skipped: true };
    let { response } = result;
    const plan = REQUEST_PLANS.get(targetCap);
    const keyKind = plan ? authorizePlan(plan).endpoint.keySource.kind : settings.keySource?.kind;
    if (withAuth && !cacheOnly && response.status === 401 && keyKind === "helper") {
      if (onRetry401) onRetry401();
      const retried = await sendToEndpoint(0, targetCap, true);
      if (retried.skipped) return { skipped: true };
      response = retried.response;
    }
    return { response, endpoint: settings.endpoints[0], endpointIndex: 0 };
  }

  const healthState = readEndpointHealth(env, { platform });
  const indexed = settings.endpoints
    .map((ep, index) => ({ ...ep, index }))
    .filter((ep) => (typeof filterEndpoint === "function" ? filterEndpoint(ep) : true));
  if (indexed.length === 0) {
    throw new Error("no trusted ModelWarden endpoints available");
  }
  const ordered = orderEndpoints(indexed, { sessionId, conversationId, healthState, nowMs: now() });
  const cooldownMs = settings.failoverCooldownMs ?? DEFAULT_FAILOVER_COOLDOWN_MS;
  let lastError;
  let lastResponse;
  let lastEndpoint;

  for (const candidate of ordered) {
    if (!shouldContinue()) return { skipped: true };
    const targetCap =
      prebuiltTarget && candidate.index === 0
        ? prebuiltTarget
        : prepareRequest(settings, apiPath, { control, endpointIndex: candidate.index });
    try {
      const result = await sendToEndpoint(candidate.index, targetCap, false);
      if (result.skipped) return { skipped: true };
      let { response } = result;
      const plan = REQUEST_PLANS.get(targetCap);
      const keyKind = plan ? authorizePlan(plan).endpoint.keySource.kind : undefined;
      if (withAuth && !cacheOnly && response.status === 401 && keyKind === "helper") {
        if (onRetry401) onRetry401();
        const retried = await sendToEndpoint(candidate.index, targetCap, true);
        if (retried.skipped) return { skipped: true };
        response = retried.response;
      }
      if (isFailoverEligibleResponse(response.status, response.body)) {
        markEndpointUnhealthy(candidate.baseUrl, { env, platform, nowMs: now(), cooldownMs });
        lastResponse = response;
        lastEndpoint = candidate;
        continue;
      }
      if (response.status === 200 || hasValidModelWardenBody(response.body)) {
        clearEndpointUnhealthy(candidate.baseUrl, { env, platform, nowMs: now() });
      }
      return { response, endpoint: candidate, endpointIndex: candidate.index };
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
    return { response: lastResponse, endpoint: lastEndpoint, endpointIndex: lastEndpoint.index };
  }
  throw lastError ?? new Error("no ModelWarden endpoints available");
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

function expectedTranscriptRoots(env = process.env) {
  const roots = [];
  const push = (candidate) => {
    if (typeof candidate === "string" && candidate.trim() !== "" && path.isAbsolute(candidate.trim())) {
      roots.push(path.resolve(candidate.trim()));
    }
  };
  const home = firstNonEmpty(env?.HOME, env?.USERPROFILE);
  if (home) {
    push(path.join(home, ".gemini"));
    push(path.join(home, ".antigravity"));
    push(path.join(home, ".config", "antigravity"));
  }
  const xdg = firstNonEmpty(env?.XDG_DATA_HOME);
  if (xdg) push(path.join(xdg, "antigravity"));
  push(firstNonEmpty(env?.ANTIGRAVITY_HOME));
  push(firstNonEmpty(env?.GEMINI_HOME));
  return roots;
}

function isWithinDirectory(candidate, root) {
  let resolvedCandidate = candidate;
  let resolvedRoot = root;
  try {
    resolvedCandidate = realpathSync(candidate);
  } catch {
    return false;
  }
  try {
    resolvedRoot = realpathSync(root);
  } catch {
    return false;
  }
  const rel = path.relative(resolvedRoot, resolvedCandidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function isAllowedTranscriptPath(file, env = process.env) {
  const roots = expectedTranscriptRoots(env);
  if (roots.length === 0) return false;
  return roots.some((root) => isWithinDirectory(file, root));
}

function withRegularFileSource(file, use, { env = process.env, enforceRoot = true } = {}) {
  let fd;
  try {
    if (enforceRoot && !isAllowedTranscriptPath(file, env)) return [];
    const preStat = lstatSync(file);
    if (!preStat.isFile()) return [];
    const openFlags = fsConstants.O_RDONLY
      | (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(file, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return [];
    if (stat.dev !== preStat.dev || stat.ino !== preStat.ino) return [];
    if (process.platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0) return [];
    }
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
    env = process.env,
    enforceRoot = true,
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
      { env, enforceRoot });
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
// State directory, hourly licence warnings, and per-session hook_budget_ms (T)
// ---------------------------------------------------------------------------

export const LICENSE_WARNING_REPEAT_MS = 3_600_000;
const LICENSE_WARNING_FILE = "license-warning.json";
const MAX_WARNING_MESSAGE_CHARS = 600;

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

export function licenseWarningText(warning) {
  if (!warning || typeof warning !== "object") return undefined;
  const { message, warning_id: warningId } = warning;
  if (typeof message !== "string" || message.trim() === "") return undefined;
  if (typeof warningId !== "string" || warningId === "" || warningId.length > 200) return undefined;
  return boundedReason(message, MAX_WARNING_MESSAGE_CHARS);
}

export function takeLicenseWarning(
  warning,
  { env = process.env, platform = process.platform, now = Date.now() } = {},
) {
  const text = licenseWarningText(warning);
  if (text === undefined) return undefined;
  const root = stateRoot(env, platform);
  if (!root) return text;
  const file = stateFile(root, LICENSE_WARNING_FILE, platform);
  try {
    const shown = JSON.parse(readOwnedFile(file, { privateOnly: true, platform }));
    const age = now - shown?.shown_at;
    if (
      shown?.warning_id === warning.warning_id &&
      Number.isFinite(age) &&
      age >= 0 &&
      age < LICENSE_WARNING_REPEAT_MS
    ) {
      return undefined;
    }
  } catch {
    // No record yet, or one this user cannot trust: show the warning.
  }
  const temporary = `${file}.${process.pid}.tmp`;
  try {
    mkdirSync(root, { recursive: true, mode: 0o700 });
    writeFileSync(temporary, JSON.stringify({ warning_id: warning.warning_id, shown_at: now }), {
      mode: 0o600,
      flag: "wx",
    });
    renameSync(temporary, file);
  } catch (error) {
    rmSync(temporary, { force: true });
    log(`could not record the licence warning (${error.code ?? error.message}); it may show again`);
  }
  return text;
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
