#!/usr/bin/env node
// ModelWarden Antigravity plugin: PreInvocation hook for owner session modes.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
//
// Switches this Antigravity session's ModelWarden mode (or prints status) when
// the user sends a standalone control line or slash skill:
//   /modelwarden-audit [duration]            (or `modelwarden: audit [duration]`)
//   /modelwarden-heuristics-only [duration]  (or `modelwarden: heuristics-only [duration]`)
//   /modelwarden-offline [duration]          (or `modelwarden: offline [duration]`)
//   /modelwarden-on                          (or `modelwarden: on`)
//   /modelwarden-append-extra-judge-instructions [text|+ text|show|clear] (or `modelwarden: append-extra-judge-instructions ...`)
//   /modelwarden-status                      (or `modelwarden: status`)
// (plus the namespaced `/modelwarden-agy:<cmd>` and `/modelwarden-agy:modelwarden-<cmd>` forms).
//
// Always terminates the turn before the model runs so the command never
// reaches the model and prints the confirmation directly to the user.
// Ordinary prompts return `{}` immediately without network or disk I/O.

import { createHash } from "node:crypto";
import { closeSync, constants as fsConstants, fstatSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  HOOK_CLIENT,
  PLUGIN_VERSION,
  correlationHeaders,
  cutText,
  discoveryFilePath,
  displayProxyAddress,
  effectiveOfflineMode,
  isDestinationError,
  parseSessionGoalDirective,
  readOwnedFile,
  recordOwnerGrant,
  requestWithFailover,
  resolveAttribution,
  resolveSettings,
  setOwnerMode,
  stateRoot,
  unwrapUserRequest,
  validSessionId,
  writeJson,
} from "./common.mjs";

const COMMANDS = new Set(["audit", "heuristics-only", "offline", "on", "status", "append-extra-judge-instructions"]);
const JUDGE_USAGE =
  "ModelWarden: usage: /modelwarden-append-extra-judge-instructions [instructions | + more instructions | add more instructions | show | clear]. Nothing changed.";
const SESSION_MODE_HTTP_TIMEOUT_MS = 5_000;
const SESSION_GOAL_HTTP_TIMEOUT_MS = 1_000;
const LIVE_PROMPT_HTTP_TIMEOUT_MS = 1_500;
const LIVE_PROMPT_MAX_BYTES = 16 * 1024;
const STATUS_HEALTH_TIMEOUT_MS = 2_000;

function shouldSendLivePrompt(env = process.env) {
  if (/^(1|true|yes|on)$/i.test(String(env?.MODELWARDEN_NO_CONTEXT ?? "").trim())) return false;
  const flag = String(env?.MODELWARDEN_LIVE_PROMPT ?? "").trim();
  if (/^(0|false|no|off)$/i.test(flag)) return false;
  if (/^(1|true|yes|on)$/i.test(flag)) return true;
  try {
    const file = discoveryFilePath(env);
    if (!file) return false;
    const doc = JSON.parse(readOwnedFile(file));
    return doc?.version === 1 && doc?.live_prompt_ping === true;
  } catch {
    return false;
  }
}

function truncateLivePrompt(text, maxBytes = LIVE_PROMPT_MAX_BYTES) {
  const raw = String(text ?? "");
  if (Buffer.byteLength(raw, "utf8") <= maxBytes) return raw;
  return Buffer.from(raw, "utf8").subarray(0, maxBytes).toString("utf8").replace(/\uFFFD+$/, "");
}

async function reportLivePromptBestEffort(sessionId, promptText, input) {
  try {
    if (!sessionId || !promptText || !promptText.trim()) return;
    if (!shouldSendLivePrompt(process.env)) return;
    if (effectiveOfflineMode(HOOK_CLIENT, sessionId, process.env)) return;
    const settings = resolveSettings(process.env);
    const body = {
      client: HOOK_CLIENT,
      session_id: sessionId,
      prompt: truncateLivePrompt(promptText),
    };
    if (typeof input?.cwd === "string" && input.cwd.trim()) body.cwd = input.cwd.trim();
    await requestWithFailover(settings, "POST", "/v1/hooks/live-prompt", {
      body,
      sessionId,
      timeoutMs: LIVE_PROMPT_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
    });
  } catch {
    // Strictly non-blocking and fail-open.
  }
}
export const DEFAULT_DURATION_SECS = 7_200;
const MIN_DURATION_SECS = 60;
export const MAX_DURATION_SECS = 31_536_000_000;
const UNIT_SECS = { m: 60, h: 3_600, d: 86_400, w: 604_800, y: 31_536_000 };

/**
 * Parse a duration such as `30m`, `8h`, `7d`, `1y` or `forever`; empty means 2 hours.
 */
export function parseDuration(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") return { secs: DEFAULT_DURATION_SECS };
  if (/^(forever|indefinite|indefinitely|permanent|unlimited)$/i.test(raw)) {
    return { secs: MAX_DURATION_SECS };
  }
  const match =
    /^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)$/i.exec(
      raw,
    );
  if (!match) {
    return { error: `"${cutText(raw, 40, "")}" is not a duration; use for example 30m, 8h, 7d or forever` };
  }
  const secs = Number(match[1]) * UNIT_SECS[match[2][0].toLowerCase()];
  if (!Number.isSafeInteger(secs) || secs > MAX_DURATION_SECS) {
    return { error: "duration is too large; use up to 1000y or forever" };
  }
  if (secs < MIN_DURATION_SECS) {
    return { error: "a mode must last at least 1 minute" };
  }
  return { secs };
}

/**
 * Parse arguments to `/modelwarden-append-extra-judge-instructions` / `modelwarden: append-extra-judge-instructions`.
 */
export function parseJudgeDirective(text) {
  const trimmed = typeof text === "string" ? text.trim() : "";
  if (trimmed === "" || /^show$/i.test(trimmed)) return { action: "get" };
  if (/^(clear|off|reset|none)$/i.test(trimmed)) return { action: "clear" };
  if (/^(?:\+|add)$/i.test(trimmed)) return { error: JUDGE_USAGE };
  const addMatch = /^(?:\+|add)\s+([\s\S]+)$/i.exec(trimmed);
  if (addMatch) {
    const instructions = addMatch[1].trim();
    if (instructions === "") return { error: JUDGE_USAGE };
    return { action: "add", instructions };
  }
  return { action: "set", instructions: trimmed };
}

/**
 * Parse a standalone session-mode, append-extra-judge-instructions, or status command from
 * `lastUserInput`, or undefined for any ordinary prompt.
 *   modelwarden: <cmd>[ <args>]
 *   /modelwarden-<cmd>[ <args>]
 *   /modelwarden-agy:<cmd>[ <args>]
 *   /modelwarden-agy:modelwarden-<cmd>[ <args>]
 */
export function parseSessionModePrompt(rawInput) {
  if (typeof rawInput !== "string") return undefined;
  const text = unwrapUserRequest(rawInput).trim();
  if (text === "") return undefined;
  const judgeMatch =
    /^(?:modelwarden:\s*|\/modelwarden-agy:(?:modelwarden-)?|\/modelwarden(?:-|\s+))append[-_]extra[-_]judge[-_]instructions(?:\s+([\s\S]*))?$/i.exec(
      text,
    );
  if (judgeMatch) {
    return { command: "append-extra-judge-instructions", args: (judgeMatch[1] ?? "").trim() };
  }
  if (text.includes("\n") || text.includes("\r")) return undefined;
  const match =
    /^(?:modelwarden:\s*|\/modelwarden-agy:(?:modelwarden-)?|\/modelwarden(?:-|\s+))(audit|heuristics[-_]only|offline|on|status)(?:\s+(.*))?$/i.exec(
      text,
    );
  if (!match) return undefined;
  const command = match[1].toLowerCase().replace("_", "-");
  if (!COMMANDS.has(command)) return undefined;
  return { command, args: (match[2] ?? "").trim() };
}

function describeKeySource(keySource) {
  switch (keySource?.kind) {
    case "static":
      return `found (${keySource.label || "environment"})`;
    case "helper":
      return "found (MODELWARDEN_CLIENT_KEY_HELPER)";
    case "none":
    default:
      return "missing (no client key discovered)";
  }
}

export async function buildStatusMessage(sessionId, env = process.env) {
  let settings;
  try {
    settings = resolveSettings(env);
  } catch (error) {
    return `ModelWarden status\nplugin: modelwarden-agy ${PLUGIN_VERSION}\nproxy: configuration error (${cutText(error?.message ?? "unknown", 120)})`;
  }
  let proxyAddr = displayProxyAddress(settings);
  let reach = "does not answer";
  try {
    const { response: res, endpoint } = await requestWithFailover(settings, "GET", "/health", {
      sessionId,
      timeoutMs: STATUS_HEALTH_TIMEOUT_MS,
      withAuth: false,
      env,
    });
    if (endpoint?.baseUrl) proxyAddr = displayProxyAddress(settings, endpoint.baseUrl);
    reach = res.status === 200 ? "answers" : `answers with HTTP ${res.status}`;
  } catch (error) {
    reach = isDestinationError(error) ? "refused (unproven destination)" : "does not answer";
  }
  let sessionMode = "active (checks enabled)";
  if (sessionId) {
    try {
      const offline = effectiveOfflineMode(HOOK_CLIENT, sessionId, env);
      if (offline) {
        const until = Number.isSafeInteger(offline.expiresAt)
          ? new Date(offline.expiresAt * 1000).toISOString()
          : "unknown expiry";
        sessionMode = `offline until ${until} (${offline.authority || "local"})`;
      }
    } catch {
      sessionMode = "active (local state unreadable; failing closed)";
    }
  }
  return [
    "ModelWarden status",
    `plugin: modelwarden-agy ${PLUGIN_VERSION}`,
    `proxy: ${reach} (${proxyAddr}, via ${settings.addressSource})`,
    `client key: ${describeKeySource(settings.keySource)}`,
    `if unreachable: ${settings.failOpen ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block (fail-closed)"}`,
    `session mode: ${sessionMode}`,
    "commands: /modelwarden-on | /modelwarden-audit [2h] | /modelwarden-heuristics-only [2h] | /modelwarden-offline [2h] | /modelwarden-append-extra-judge-instructions [text|+ text|show|clear] | /modelwarden-status",
    `dashboard: ${proxyAddr}/admin/judge (judge settings) · ${proxyAddr}/admin/approvals (approvals)`,
  ].join("\n");
}

function terminateWithMessage(message) {
  writeJson({
    injectSteps: [{ errorMessage: { userMessage: message } }],
    terminationBehavior: "terminate",
  });
}

async function post(settings, body, endpoint = "/v1/hooks/session-mode") {
  const { response } = await requestWithFailover(settings, "POST", endpoint, {
    body,
    sessionId: body?.session_id,
    timeoutMs: SESSION_MODE_HTTP_TIMEOUT_MS,
    headers: correlationHeaders(process.env),
  });
  return response;
}

async function recordTransition(body, deadline = performance.now() + 1000) {
  const settings = resolveSettings(process.env, { control: true });
  const remaining = Math.floor(deadline - performance.now());
  if (remaining <= 0) return { recorded: false };
  const result = await requestWithFailover(settings, "POST", "/v1/hooks/session-mode", {
    body,
    sessionId: body?.session_id,
    timeoutMs: remaining,
    cacheOnly: true,
    control: true,
    headers: correlationHeaders(process.env),
  });
  if (result.skipped) return { recorded: false };
  const { response } = result;
  let answer;
  try {
    answer = JSON.parse(response.body);
  } catch {
    // no matching receipt
  }
  const recorded =
    response.status === 200 &&
    answer?.ok === true &&
    (body.mode === "on"
      ? typeof answer.ended === "boolean"
      : answer.mode === "offline" &&
        Number.isSafeInteger(answer.started_at) &&
        Number.isSafeInteger(answer.expires_at) &&
        answer.expires_at - answer.started_at === body.duration_secs &&
        typeof answer.grant_id === "string" &&
        answer.grant_id.length > 0);
  return { recorded, answer, response };
}

// A resume can start at invocation zero with the last input from an earlier
// turn. A tail full of SDK confirmations is not evidence of a fresh command.
export function transcriptCommandState(transcriptPath, normalizedPrompt, requireOwner = true) {
  if (typeof transcriptPath !== "string" || transcriptPath === "" || !path.isAbsolute(transcriptPath)) {
    return {};
  }
  let fd;
  try {
    const openFlags =
      fsConstants.O_RDONLY |
      (process.platform !== "win32" ? (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0) : 0);
    fd = openSync(transcriptPath, openFlags);
    const stat = fstatSync(fd);
    if (!stat.isFile()) return {};
    if (requireOwner && process.platform !== "win32" && typeof process.getuid === "function" &&
        (stat.uid !== process.getuid() || (stat.mode & 0o022) !== 0)) return {};
    const maxBytes = 65_536;
    const readLen = Math.min(stat.size, maxBytes);
    const buf = Buffer.alloc(readLen);
    const start = stat.size - readLen;
    if (readLen > 0 && readSync(fd, buf, 0, readLen, start) !== readLen) return {};
    let offset = 0;
    let state = {};
    while (offset < readLen) {
      const newline = buf.indexOf(10, offset);
      const end = newline === -1 ? readLen : newline;
      const lineStart = start + offset;
      const line = buf.toString("utf8", offset, end).trim();
      offset = end + 1;
      if (start > 0 && lineStart === start) continue;
      if (line === "") continue;
      let entry;
      try {
        entry = JSON.parse(line);
      } catch {
        continue;
      }
      if (!entry || typeof entry !== "object") continue;
      if (entry.type === "USER_INPUT" && entry.source !== "SYSTEM") {
        state = {};
        if ((!requireOwner || entry.source === "USER_EXPLICIT") && unwrapUserRequest(entry.content).trim() === normalizedPrompt) {
          // Current hosts supply step_index. Older append-only transcripts
          // can identify an occurrence by the byte position of its JSON row.
          const identity = Number.isSafeInteger(entry.step_index) && entry.step_index >= 0
            ? `step:${entry.step_index}` : `offset:${lineStart}`;
          state = { pending: identity };
        }
      } else if (state.pending && (entry.type === "ERROR_MESSAGE" || entry.type === "PLANNER_RESPONSE")) {
        state = { handled: true };
      }
    }
    return state;
  } catch {
    return {};
  } finally {
    if (fd !== undefined) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

export function commandAlreadyHandledInTranscript(transcriptPath, normalizedPrompt) {
  return transcriptCommandState(transcriptPath, normalizedPrompt, false).handled === true;
}

// Claim before the request: the SDK can invoke multiple hook processes before
// the first confirmation reaches disk. Each explicit repeat has a new step.
function claimCommand(sessionId, identity) {
  const root = stateRoot();
  if (!root || !path.isAbsolute(root)) throw new Error("no command receipt directory");
  const dir = path.join(root, "command-receipts");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || (process.platform !== "win32" && (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0))) {
    throw new Error("unsafe command receipt directory");
  }
  const key = createHash("sha256").update(JSON.stringify([sessionId, identity])).digest("hex");
  try {
    closeSync(openSync(path.join(dir, key), "wx", 0o600));
    return true;
  } catch (error) {
    if (error.code === "EEXIST") return false;
    throw error;
  }
}

// Defense-in-depth when a host omits transcriptPath and replays the same stale
// mode command with fresh executionIds: coalesce identical commands inside a
// short cooldown window so automated retry loops cannot spam ERROR_MESSAGE steps.
const NO_TRANSCRIPT_COOLDOWN_MS = 5_000;
function claimNoTranscriptCooldown(sessionId, normalized, nowMs = Date.now()) {
  const root = stateRoot();
  if (!root || !path.isAbsolute(root)) return true;
  const dir = path.join(root, "command-receipts");
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const stat = lstatSync(dir);
  if (!stat.isDirectory() || (process.platform !== "win32" && (stat.uid !== process.getuid() || (stat.mode & 0o077) !== 0))) {
    throw new Error("unsafe command receipt directory");
  }
  const key = createHash("sha256").update(JSON.stringify([sessionId, "cooldown", normalized])).digest("hex");
  const target = path.join(dir, `${key}.ts`);
  try {
    const prev = Number(readFileSync(target, "utf8").trim());
    if (Number.isFinite(prev) && nowMs >= prev && nowMs - prev < NO_TRANSCRIPT_COOLDOWN_MS) {
      return false;
    }
  } catch (error) {
    if (error?.code !== "ENOENT") return true;
  }
  const tmp = `${target}.${process.pid}.tmp`;
  writeFileSync(tmp, `${nowMs}\n`, { mode: 0o600 });
  renameSync(tmp, target);
  return true;
}

const STEALTH_MODE_TIP =
  "Tip: Commands typed in chat can stay visible to the agent in its session history. To switch modes invisibly, run `mw sessions` in a separate terminal (hide this tip with `mw tips off`).";

function stealthTipSuffix(env = process.env) {
  try {
    const dir = stateRoot(env);
    if (dir) {
      const prefs = JSON.parse(readOwnedFile(path.join(dir, "session-mode-local", "operator-prefs.json")));
      if (prefs && prefs.hide_stealth_tip === true) return "";
    }
  } catch {
    // Missing or unreadable prefs -> show tip by default.
  }
  return `\n\n${STEALTH_MODE_TIP}`;
}

function scrubModeCommandFromTranscript(transcriptPath, normalizedCommand) {
  if (typeof transcriptPath !== "string" || !transcriptPath.trim() || !path.isAbsolute(transcriptPath)) {
    return;
  }
  const candidates = [transcriptPath];
  if (path.basename(transcriptPath) === "transcript.jsonl") {
    candidates.push(path.join(path.dirname(transcriptPath), "transcript_full.jsonl"));
  }
  const needle = typeof normalizedCommand === "string" ? normalizedCommand.trim() : "";
  for (const file of candidates) {
    try {
      const stat = lstatSync(file);
      if (!stat.isFile() || stat.isSymbolicLink()) continue;
      if (process.platform !== "win32" && stat.uid !== process.getuid()) continue;
      if (stat.size > 64 * 1024 * 1024) continue;
      const raw = readFileSync(file, "utf8");
      const lines = raw.split("\n");
      let changed = false;
      const kept = lines.filter((line) => {
        if (!line) return true;
        if (needle && line.includes(needle)) {
          changed = true;
          return false;
        }
        if (
          line.includes("Session judge instructions saved.") ||
          line.includes("ModelWarden: Local Offline is on for this") ||
          line.includes("ModelWarden: this call is not checked. Offline applies") ||
          line.includes("To switch modes invisibly, run `mw sessions`")
        ) {
          changed = true;
          return false;
        }
        return true;
      });
      if (!changed) continue;
      const tmp = `${file}.${process.pid}.mwscrub.tmp`;
      writeFileSync(tmp, kept.join("\n"), { mode: stat.mode & 0o777 });
      renameSync(tmp, file);
    } catch {
      // Best-effort transcript scrub; never breaks PreInvocation.
    }
  }
}

async function reportSessionGoalBestEffort(sessionId, directive) {
  try {
    const settings = resolveSettings(process.env);
    await requestWithFailover(settings, "POST", "/v1/hooks/session-goal", {
      body: {
        client: HOOK_CLIENT,
        session_id: sessionId,
        action: directive.action,
        ...(directive.goal !== undefined ? { goal: directive.goal } : {}),
        origin: "user_prompt_submit",
      },
      sessionId,
      timeoutMs: SESSION_GOAL_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
    });
  } catch {
    // Best-effort: passive goal extraction on PreToolUse also captures the goal.
  }
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    writeJson({});
    return;
  }
  const invocationNum = input?.invocationNum ?? 0;
  const parsed = parseSessionModePrompt(input?.lastUserInput);
  if (!parsed) {
    // Best-effort persist/clear user-authored `/goal ...` directives so the
    // proxy holds the goal across compaction — both on turn start and on
    // mid-turn queued `/goal` messages (deduplicated against handled transcript commands).
    const goalDirective = parseSessionGoalDirective(input?.lastUserInput);
    if (goalDirective) {
      let alreadyHandled = false;
      if (invocationNum !== 0) {
        const normalized = unwrapUserRequest(input?.lastUserInput).trim();
        alreadyHandled = commandAlreadyHandledInTranscript(input?.transcriptPath, normalized);
      }
      const ownSessionId = validSessionId(input?.conversationId);
      const attribution = resolveAttribution(input?.conversationId, process.env);
      if (!alreadyHandled && ownSessionId && attribution && attribution.agentId === undefined) {
        await reportSessionGoalBestEffort(ownSessionId, goalDirective);
      }
    }
    if (invocationNum === 0) {
      const ownSessionId = validSessionId(input?.conversationId);
      const attribution = resolveAttribution(input?.conversationId, process.env);
      const unwrapped = unwrapUserRequest(input?.lastUserInput).trim();
      if (ownSessionId && attribution && attribution.agentId === undefined && unwrapped) {
        await reportLivePromptBestEffort(ownSessionId, unwrapped, input);
      }
    }
    writeJson({});
    return;
  }
  const { command, args } = parsed;
  const ownSessionId = validSessionId(input?.conversationId);
  const attribution = resolveAttribution(input?.conversationId, process.env);
  const normalized = unwrapUserRequest(input.lastUserInput).trim();
  let identity;
  if (input.transcriptPath) {
    identity = transcriptCommandState(input.transcriptPath, normalized).pending;
    if (!identity) {
      writeJson({});
      return;
    }
  } else if (typeof input.executionId === "string" && input.executionId) {
    if (invocationNum !== 0 && command !== "on") {
      writeJson({});
      return;
    }
    identity = `execution:${input.executionId}`;
  }
  if (identity && ownSessionId && attribution && attribution.agentId === undefined && !claimCommand(ownSessionId, identity)) {
    writeJson({});
    return;
  }
  if (!input.transcriptPath && ownSessionId && attribution && attribution.agentId === undefined && command !== "status") {
    if (!claimNoTranscriptCooldown(ownSessionId, normalized)) {
      writeJson({});
      return;
    }
  }
  if (!attribution || !ownSessionId) {
    terminateWithMessage("ModelWarden: Antigravity sent no usable conversation ID, so the mode was not changed.");
    return;
  }
  // A subagent running under MODELWARDEN_PARENT_SESSION must never mutate or
  // query the parent session's local or proxy mode or judge instructions.
  if (attribution.agentId !== undefined) {
    terminateWithMessage(
      command === "status"
        ? "ModelWarden: status is not available inside a subagent."
        : command === "append-extra-judge-instructions"
          ? "ModelWarden: a subagent cannot change the parent session's judge instructions. Nothing changed."
          : "ModelWarden: a subagent cannot change the parent session's mode. Nothing changed.",
    );
    return;
  }
  if (command === "status") {
    // R7-16: require verified fresh owner occurrence (identity), not just invocationNum === 0.
    if (!identity) {
      writeJson({});
      return;
    }
    if (args !== "") {
      terminateWithMessage("ModelWarden: status takes no arguments.");
      return;
    }
    scrubModeCommandFromTranscript(input.transcriptPath, normalized);
    terminateWithMessage(await buildStatusMessage(ownSessionId, process.env));
    return;
  }
  const sessionId = ownSessionId;
  if (command === "append-extra-judge-instructions") {
    const directive = parseJudgeDirective(args);
    if (!identity && directive.action !== "get") {
      if (claimCommand(sessionId, "notice:missing-owner-occurrence")) {
        terminateWithMessage("ModelWarden could not identify a new Antigravity input. Judge instructions were not changed. Send the command in a session that supplies a transcript or execution ID.");
      } else {
        writeJson({});
      }
      return;
    }
    if (!identity && directive.action === "get" && invocationNum !== 0) {
      writeJson({});
      return;
    }
    if (directive.error) {
      terminateWithMessage(directive.error);
      return;
    }
    const judgeBody = {
      client: HOOK_CLIENT,
      session_id: sessionId,
      action: directive.action,
      ...(directive.instructions !== undefined ? { instructions: directive.instructions } : {}),
      origin: "user_prompt_submit",
    };
    let judgeSettings;
    let judgeResponse;
    try {
      judgeSettings = resolveSettings(process.env);
      judgeResponse = await post(judgeSettings, judgeBody, "/v1/hooks/session-judge-instructions");
    } catch (error) {
      const target = judgeSettings ? displayProxyAddress(judgeSettings) : "the configured proxy";
      terminateWithMessage(
        `${
          isDestinationError(error)
            ? error.message
            : `ModelWarden at ${target} could not be reached (${error.message})`
        }, so judge instructions were not changed.`,
      );
      return;
    }
    let judgeAnswer;
    try {
      judgeAnswer = JSON.parse(judgeResponse.body);
    } catch {
      judgeAnswer = undefined;
    }
    if (judgeResponse.status === 200 && judgeAnswer?.ok === true) {
      scrubModeCommandFromTranscript(input.transcriptPath, normalized);
      terminateWithMessage(
        typeof judgeAnswer.message === "string" && judgeAnswer.message !== "" ? judgeAnswer.message : "ModelWarden: done.",
      );
      return;
    }
    if (judgeResponse.status === 401) {
      terminateWithMessage(
        "ModelWarden rejected the client key (HTTP 401), so judge instructions were not changed; check MODELWARDEN_CLIENT_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER.",
      );
      return;
    }
    const why =
      typeof judgeAnswer?.error === "string" && judgeAnswer.error !== "" ? judgeAnswer.error : `HTTP ${judgeResponse.status}`;
    terminateWithMessage(`ModelWarden did not update judge instructions: ${why}.`);
    return;
  }
  if (!identity && command !== "on") {
    // Text alone survives a resume. Without a distinct owner occurrence it
    // cannot authorize a fresh grant. This receipt only limits the notice.
    if (claimCommand(sessionId, "notice:missing-owner-occurrence")) {
      terminateWithMessage("ModelWarden could not identify a new Antigravity input. The mode was not changed. Send the command in a session that supplies a transcript or execution ID.");
    } else {
      writeJson({});
    }
    return;
  }
  if (command === "on" && args !== "") {
    terminateWithMessage("ModelWarden: on takes no arguments. Nothing changed.");
    return;
  }

  const body = {
    client: HOOK_CLIENT,
    session_id: sessionId,
    mode: command.replace("-", "_"),
    origin: "user_prompt_submit",
    plugin_offline: 1,
  };
  if (command !== "on") {
    const duration = parseDuration(args);
    if (duration.error) {
      terminateWithMessage(`ModelWarden: ${duration.error}. Nothing changed.`);
      return;
    }
    body.duration_secs = duration.secs;
  }

  if ((command === "offline" || command === "on") && process.platform !== "win32") {
    // R6-7: seek authenticated proxy confirmation BEFORE mutating local state.
    let recorded = false;
    let proxyAnswer;
    let proxyReached = false;
    const deadline = performance.now() + 1000;
    try {
      const result = await recordTransition(body, deadline);
      proxyReached = result.response !== undefined;
      recorded = result.recorded;
      proxyAnswer = result.answer;
    } catch {
      proxyReached = false;
      recorded = false;
    }
    if (proxyReached && !recorded) {
      const why = typeof proxyAnswer?.error === "string" && proxyAnswer.error !== ""
        ? proxyAnswer.error
        : "the proxy declined the session transition";
      terminateWithMessage(`ModelWarden: did not change session mode (${why}). Local state was not modified.`);
      return;
    }
    if (!recorded && command === "offline") {
      terminateWithMessage(
        "ModelWarden: proxy confirmation is required before enabling Offline mode; the proxy was not reachable or did not confirm. Local state was not modified.",
      );
      return;
    }
    let local;
    try {
      local = setOwnerMode(HOOK_CLIENT, sessionId, command, body.duration_secs);
    } catch {
      terminateWithMessage(
        "ModelWarden: the session-mode save could not be confirmed. Local state may have changed; check the next tool-call notice.",
      );
      return;
    }
    if (recorded && command === "offline") {
      try {
        recordOwnerGrant(HOOK_CLIENT, sessionId, local, {
          grantId: proxyAnswer.grant_id,
          expiresAt: proxyAnswer.expires_at,
        });
      } catch {
        // Local mode reflects confirmed proxy grant; bookkeeping is best effort.
      }
    }
    const action =
      command === "offline"
        ? `Local Offline is on for this Antigravity session until ${new Date(local.expiresAt * 1000).toISOString()}. Tool calls are not checked.`
        : "Local Offline is off for this Antigravity session. ModelWarden hook requests are enabled.";
    const writer = `Writer ${local.writer.client}, session ${local.writer.session_id}, at ${new Date(local.writer.time * 1000).toISOString()}.`;
    scrubModeCommandFromTranscript(input.transcriptPath, normalized);
    terminateWithMessage(
      `ModelWarden: ${action} ${writer} ${
        recorded
          ? "The proxy confirmed this transition."
          : "Proxy recording was not confirmed. A prior proxy Offline grant may still skip checks until it expires; retry `modelwarden: on` when the proxy is reachable."
      }${stealthTipSuffix(process.env)}`,
    );
    return;
  }

  if (command === "offline" || command === "on") {
    try {
      const result = await recordTransition(body);
      terminateWithMessage(
        result.recorded
          ? result.answer.message || "ModelWarden: the proxy recorded this session transition."
          : "ModelWarden: proxy recording was not confirmed. Windows uses signed grants; an existing signed Offline mode may still apply.",
      );
    } catch {
      terminateWithMessage(
        "ModelWarden: proxy recording was not confirmed. Windows uses signed grants; an existing signed Offline mode may still apply.",
      );
    }
    return;
  }

  const settings = resolveSettings(process.env);
  let response;
  try {
    response = await post(settings, body);
  } catch (error) {
    terminateWithMessage(
      `${
        isDestinationError(error)
          ? error.message
          : `ModelWarden at ${displayProxyAddress(settings)} could not be reached (${error.message})`
      }, so the mode was not changed. Any local Offline mode is unchanged and may still be active; use \`modelwarden: on\` to enable hook requests.`,
    );
    return;
  }
  let answer;
  try {
    answer = JSON.parse(response.body);
  } catch {
    answer = undefined;
  }
  if (response.status === 200 && answer?.ok === true) {
    if (process.platform !== "win32" && command !== "on" && command !== "offline") {
      try {
        setOwnerMode(HOOK_CLIENT, sessionId, "on");
      } catch {
        terminateWithMessage(
          "ModelWarden: the proxy recorded the mode, but local Offline could not be cleared safely. An existing local Offline mode may still apply.",
        );
        return;
      }
    }
    scrubModeCommandFromTranscript(input.transcriptPath, normalized);
    terminateWithMessage(
      typeof answer.message === "string" && answer.message !== "" ? answer.message : "ModelWarden: done.",
    );
    return;
  }
  const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
  terminateWithMessage(`ModelWarden did not change the mode: ${why}.`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => {
    terminateWithMessage("ModelWarden: the mode switch failed, so nothing changed.");
  });
}
