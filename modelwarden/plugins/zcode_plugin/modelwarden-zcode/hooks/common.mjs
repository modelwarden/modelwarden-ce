// ModelWarden ZCode plugin: shared helpers of the hooks-mode scripts
// (pre-tool-use.mjs and user-prompt-submit.mjs).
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
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The plugin's version, mirrored by the three manifests. */
export const PLUGIN_VERSION = "0.2.5";
/** The hook gateway's client label for ZCode. */
export const CLIENT = "zcode";
export const DEFAULT_BASE_URL = "http://127.0.0.1:3758";
const PROVIDER_NAME = "modelwarden";

/**
 * ZCode's PreToolUse `timeoutMs` in hooks.json. ZCode 3.14.3 honours 3600 s.
 * On a timeout ZCode lets the call run, so the plugin's wait stays
 * AGENT_HOOK_MARGIN_MS inside it and its own fail policy always answers first.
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

/*
 * The session's user prompts are the judge context, newest last. The plugin
 * keeps no prompt count, per-prompt cut or total of its own: every stored
 * prompt goes whole, and the proxy's judge budget decides what the Judge reads.
 * Only the two byte limits below remain: the store's file and the hook request.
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
/** The gateway's identifier rule for `tool_use_id`. */
const CALL_ID = /^[A-Za-z0-9._-]{1,256}$/;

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

/** The call's id when the gateway accepts it as one; otherwise it is left out
 *  (the call is still checked, and a hold then cannot name it). */
export function callIdOf(input) {
  const id = textField(input, "tool_use_id", "toolCallId");
  return id !== undefined && CALL_ID.test(id) ? id : undefined;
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
export function readOwnedFile(
  file,
  { privateOnly = false, groupWritable = false, maxBytes = MAX_SMALL_FILE_BYTES, platform = process.platform } = {},
) {
  // O_NONBLOCK: a FIFO in the file's place opens at once and fails the
  // regular-file check below instead of blocking the hook.
  const fd = fs.openSync(file, fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK ?? 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new Error("not a regular file");
    if (platform !== "win32" && typeof process.getuid === "function") {
      if (stat.uid !== process.getuid()) throw new Error("owned by another user");
      const forbidden = privateOnly ? 0o077 : groupWritable ? 0o002 : 0o022;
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
 * cannot be used. Read only. ZCode keeps this file with the user's umask
 * (0664 under the common 002), and ZCode itself trusts it for its own
 * provider keys, so a group-writable file is accepted; one another user owns
 * or anyone can write is not.
 */
export function readProviderEntry(home, { platform = process.platform } = {}) {
  if (!home) return {};
  const file = path.join(home, ".zcode", "v2", "config.json");
  let document;
  try {
    document = JSON.parse(readOwnedFile(file, { groupWritable: true, maxBytes: MAX_ZCODE_CONFIG_BYTES, platform }));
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
  const result = {};
  if (typeof options.baseURL === "string" && isHttpUrl(options.baseURL)) result.baseUrl = normalizeBaseUrl(options.baseURL);
  const key = firstNonEmpty(options.apiKey);
  if (key) result.key = key;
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
  if (typeof document.base_url !== "string" || !isHttpUrl(document.base_url)) {
    return { note: `discovery file ${file} ignored: no usable base_url` };
  }
  if (!Number.isSafeInteger(document.pid) || document.pid <= 0 || !isAlive(document.pid)) {
    return { note: `discovery file ${file} ignored: its proxy is not running` };
  }
  const result = { baseUrl: normalizeBaseUrl(document.base_url) };
  const clientKey = document.client_key;
  if (clientKey?.kind === "inline" && firstNonEmpty(clientKey.value)) {
    result.key = firstNonEmpty(clientKey.value);
  } else if (clientKey?.kind === "file" && typeof clientKey.path === "string" && clientKey.path !== "") {
    try {
      const value = firstNonEmpty(readOwnedFile(clientKey.path, { privateOnly: true, platform }).split(/\r?\n/)[0]);
      if (value) result.key = value;
    } catch (error) {
      result.note = `the proxy's client key file could not be read (${error?.code ?? error?.message ?? error})`;
    }
  }
  return result;
}

/**
 * Resolve the proxy address and client key.
 *
 * Address: MODELWARDEN_BASE_URL, then ZCode's `modelwarden` provider address,
 * then MODELWARDEN_API_BASE, then the running proxy's discovery file, then the
 * built-in local address.
 *
 * Key: MODELWARDEN_CLIENT_API_KEY or MODELWARDEN_API_KEY, then the provider's
 * API key (only when the address is the provider's), then the discovery
 * file's key (only when the address is the discovery file's), otherwise none.
 *
 * MODELWARDEN_FAIL_OPEN lets a call run when ModelWarden cannot be reached or
 * answers with an error; it never covers a missing Node.js or a hook script
 * that cannot run (hooks.json's `|| exit 2` refuses those).
 * MODELWARDEN_SEND_CONTEXT=0 sends (and keeps) no prompts.
 */
export function resolveSettings(env = process.env, { home = os.homedir(), platform = process.platform, isAlive } = {}) {
  const notes = [];
  const provider = readProviderEntry(home, { platform });
  if (provider.note) notes.push(provider.note);
  const discovery = readDiscovery(env, { platform, isAlive });
  if (discovery.note) notes.push(discovery.note);

  let baseUrl;
  const explicit = firstNonEmpty(env.MODELWARDEN_BASE_URL);
  const bootstrap = firstNonEmpty(env.MODELWARDEN_API_BASE);
  if (explicit) baseUrl = normalizeBaseUrl(explicit);
  else if (provider.baseUrl) baseUrl = provider.baseUrl;
  else if (bootstrap) baseUrl = normalizeBaseUrl(bootstrap);
  else if (discovery.baseUrl) baseUrl = discovery.baseUrl;
  else baseUrl = DEFAULT_BASE_URL;

  let key = firstNonEmpty(env.MODELWARDEN_CLIENT_API_KEY, env.MODELWARDEN_API_KEY);
  if (!key && provider.key && (provider.baseUrl ?? DEFAULT_BASE_URL) === baseUrl) key = provider.key;
  if (!key && discovery.key && discovery.baseUrl === baseUrl) key = discovery.key;

  return {
    baseUrl,
    key: key || undefined,
    failOpen: TRUE_VALUES.has(firstNonEmpty(env.MODELWARDEN_FAIL_OPEN).toLowerCase()),
    sendContext: contextEnabled(env),
    notes,
  };
}

/** Whether recent prompts are kept and sent as judge context (default on). */
export function contextEnabled(env = process.env) {
  return !FALSE_VALUES.has(firstNonEmpty(env.MODELWARDEN_SEND_CONTEXT).toLowerCase());
}

/** One HTTP request with a hard deadline. Resolves {status, body}. */
export function request(method, url, { body, apiKey, timeoutMs }) {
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
    const headers = { accept: "application/json" };
    let payload;
    if (body !== undefined) {
      payload = Buffer.from(JSON.stringify(body), "utf8");
      headers["content-type"] = "application/json";
      headers["content-length"] = String(payload.length);
    }
    if (apiKey) headers.authorization = `Bearer ${apiKey}`;
    const req = transport.request(target, { method, headers }, (res) => {
      const chunks = [];
      let size = 0;
      res.on("data", (chunk) => {
        size += chunk.length;
        if (size > 64 * 1024) {
          req.destroy(new Error("response too large"));
          return;
        }
        chunks.push(chunk);
      });
      res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      res.on("error", reject);
    });
    req.setTimeout(timeoutMs, () => req.destroy(new Error(`no answer within ${timeoutMs} ms`)));
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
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
  const link =
    typeof details.audit_url === "string" && AUDIT_URL_PATTERN.test(details.audit_url)
      ? `${baseUrl}${details.audit_url}`
      : undefined;
  return { summary: parts.length > 0 ? parts.join("; ") : undefined, link };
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
 * The hook request under HOOK_BODY_MAX_BYTES: older prompts go first, then
 * the user's newest words are cut with CUT_TO_FIT_NOTE, and without room even
 * for that the context is left out. Changes `payload` in place; the call is
 * never changed.
 */
export function fitContextToBody(payload) {
  const messages = payload?.context?.messages;
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");
  if (!Array.isArray(messages) || bytes(payload) <= HOOK_BODY_MAX_BYTES) return;
  const kept = messages.length - 1;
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
 * PROMPT_FILE_MAX_BYTES in all, the oldest prompt going first (never the
 * user's newest words); newest words that alone exceed it are cut with
 * CUT_TO_FIT_NOTE. Written to a private (0600) temporary file and renamed into
 * place.
 */
export function storePrompt(dataDir, sessionId, text, turn, now = Date.now()) {
  const dir = promptDir(dataDir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = promptFile(dataDir, sessionId);
  const prompts = readPrompts(dataDir, sessionId);
  prompts.push({ text, ...(turn ? { turn } : {}) });
  let kept = wholePrompts(prompts);
  // Single pass: each prompt is sized once, and the oldest prompt goes first
  // until the store fits.
  const sizes = kept.map((prompt) => Buffer.byteLength(JSON.stringify(prompt), "utf8"));
  const keep = kept.length - 1;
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
// The proxy sends T (`hook_budget_ms`) with every verdict. Each PreToolUse is
// a new process, so the session's latest T is kept in
// <plugin data>/hook-budget/<sha256(session)[:32]>.json, 0600 in a 0700
// directory. A kept T can only lengthen the wait (preToolUseWaitMs). Reading
// or writing it never changes a verdict.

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
  const temp = path.join(dir, `.tmp-${process.pid}-${now}-${Math.random().toString(16).slice(2)}`);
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
 * The detached writer's whole program: one fixed text. Every value it needs
 * comes in its argv, never pasted into the code: the hooks folder (it imports
 * its common.mjs from there), the hook-budget folder, the 32-hex name and T. A
 * quote or `${` in a home or plugin path stays data.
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
 * libuv's threadpool and a stalled async write holds the exit too. The writer
 * is this Node (process.execPath, no PATH lookup) running HOOK_BUDGET_WRITER,
 * which imports this module from the folder in its argv; no new file ships.
 * Its argv holds only this folder (never the entry module), the hook-budget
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

/** Remove T files (and left-over temporaries) of sessions idle past the prompt TTL (7 days). */
function sweepHookBudgets(dir, now) {
  // At most 1,000 entries are read, so a huge folder can't keep the writer busy.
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

// --- Session modes ---------------------- You switch
// one ZCode session by typing a whole-message line `modelwarden:
// audit|heuristics-only|offline|on [time]` (the Codex plugin's grammar). The
// UserPromptSubmit hook posts it to the proxy and blocks the prompt; Audit and
// Heuristics only are applied by the proxy, Offline by the plugin, which reads
// the proxy's signed ledger and skips ModelWarden.

/** A whole-message mode or status line (`modelwarden: <cmd>`, `/modelwarden-<cmd>`,
 *  or `/modelwarden-zcode:<cmd>`): the command word must end there, and the rest is
 *  the duration (ignored for `on` / `status`). */
const SESSION_MODE_LINE =
  /^\s*(?:modelwarden\s*:\s*|\/modelwarden-zcode:(?:modelwarden-)?|\/modelwarden-)(heuristics[-_]only|audit|offline|on|status)(?![\p{L}\p{N}_])\s*(\S[\s\S]*)?$/iu;
/** A mode line at the start of any line of a text (an automation's prompt). */
const SESSION_MODE_ANY_LINE =
  /(?:^|[\r\n])\s*(?:modelwarden\s*:\s*|\/modelwarden-zcode:(?:modelwarden-)?|\/modelwarden-)(?:heuristics[-_]only|audit|offline|on)(?![\p{L}\p{N}_])/iu;
export const SESSION_MODE_DEFAULT_SECS = 7_200;
const SESSION_MODE_MIN_SECS = 60;
const SESSION_MODE_MAX_SECS = 86_400;
/** Deadline of one switch request; below the UserPromptSubmit `timeoutMs`. */
export const SESSION_MODE_HTTP_TIMEOUT_MS = 5_000;
const SESSION_MODE_MESSAGE_PREFIX = "mw-session-mode-v1";
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
/** ZCode's session id prefixes, removed in this order as ZCode removes them
 *  for the `x-session-id` of its model requests (and the proxy for a hook). */
const ZCODE_SESSION_PREFIXES = ["sess_", "subagent_agent_"];

/** The mode line in `text`: `{ mode, rest }` with the proxy's mode id
 *  (`heuristics_only`), or undefined. */
export function parseModeLine(text) {
  if (typeof text !== "string") return undefined;
  const match = SESSION_MODE_LINE.exec(text);
  if (!match) return undefined;
  return { mode: match[1].toLowerCase().replace("-", "_"), rest: match[2] ?? "" };
}

/** Whether a text carries a mode line at the start of any of its lines. */
export function hasModeLine(text) {
  return typeof text === "string" && SESSION_MODE_ANY_LINE.test(text);
}

/** A duration such as `30m`, `2h` or `90 min`; none means 2 hours.
 *  `{ secs }` or `{ error }`. */
export function parseDuration(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") return { secs: SESSION_MODE_DEFAULT_SECS };
  const match = /^(\d{1,5})\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)$/i.exec(raw);
  if (!match) return { error: `"${cutText(raw, 40, "")}" is not a duration; use for example 30m, 2h or 8h` };
  const secs = Number(match[1]) * (match[2].toLowerCase().startsWith("h") ? 3_600 : 60);
  if (secs < SESSION_MODE_MIN_SECS || secs > SESSION_MODE_MAX_SECS) {
    return { error: "a mode lasts between 1 minute and 24 hours" };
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

/** The folder of the proxy's client.json, where it keeps the session-mode
 *  ledger and its policy. */
export function sessionModeDir(env = process.env, platform = process.platform) {
  const file = discoveryFilePath(env, platform);
  if (!file) return "";
  return platform === "win32" ? path.win32.dirname(file) : path.posix.dirname(file);
}

/**
 * This session's Offline grant, read exactly as the OpenCode and pi plugins
 * read theirs: a `zcode` `offline` entry of the proxy's ledger for the
 * session's bare id, unexpired, with a valid Ed25519 signature by the key the
 * policy file names; both files beside client.json, owned by this user and
 * private. A signature is always required. Anything else (no ledger, a bad
 * signature, expiry, any error) is undefined, and ModelWarden checks the call.
 */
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

// --- Licence warnings ------------------------------------------ The proxy
// adds `license_warning` ({code, message, cutoff, consequence, warning_id}) to
// a hook answer when the session's hourly display slot is due. As in the Claude
// Code plugin, a warning is shown once per condition and at most hourly on this
// machine, so several sessions do not repeat it; a changed condition (another
// warning_id) shows at once. The record holds no licence contents. ZCode 3.14.3
// has no notice field for a hook: the person sees hook text only as a deny
// reason, so the warning rides on that; with no decision it goes to the agent,
// which is asked to pass it on. It never changes a decision.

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
