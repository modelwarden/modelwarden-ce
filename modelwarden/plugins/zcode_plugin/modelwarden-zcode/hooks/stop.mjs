#!/usr/bin/env node
// ModelWarden ZCode plugin: Stop hook (Completion Guard & lease release).
//
// Strictly fail-open invariants:
// 1. Unreachable proxy, timeout (<= 10 s default, <= 30 s max), non-200, invalid
//    JSON, or any runtime error exits 0 silently without blocking the turn.
// 2. Hard anti-loop guard: `stop_hook_active === true` / `stopHookActive === true`
//    exits 0 immediately without calling the proxy.
// 3. Subagent isolation: forwards sanitized `agent_id` when present (including
//    ZCode's `agentName`/`agent_type` child sessions) so subagent stops never
//    release parent file leases or consume parent bounce budget.
// 4. UTF-8 safe truncation: `final_response` and `user_prompt` <= 16 KiB UTF-8.
// 5. On HTTP 200 with `action === "bounce"` and non-empty `challenge`, emits
//    `{"decision":"block","reason":challenge}` and exits 0; otherwise silent exit 0.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  CLIENT,
  correlationHeaders,
  field,
  offlineGrant,
  pluginDataDir,
  readPrompts,
  requestWithFailover,
  resolveSettings,
  sanitizeLabel,
  sessionIdOf,
  textField,
  trustedForAllow,
  zcodeSessionKey,
} from "./common.mjs";

export const STOP_HTTP_TIMEOUT_MS = 10_000;
export const STOP_MAX_TIMEOUT_MS = 30_000;
export const STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024;

export function resolveStopTimeoutMs(env = process.env) {
  const raw = typeof env?.MODELWARDEN_STOP_TIMEOUT_MS === "string"
    ? env.MODELWARDEN_STOP_TIMEOUT_MS.trim()
    : "";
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
  const safe = typeof text.toWellFormed === "function"
    ? text.toWellFormed()
    : text.replace(/[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/g, "\ufffd");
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

function firstNonEmptyString(...values) {
  for (const value of values) {
    if (typeof value === "string" && value.trim() !== "") return value;
  }
  return "";
}

async function main() {
  const input = JSON.parse(readFileSync(0, "utf8"));
  if (!input || typeof input !== "object" || Array.isArray(input)) return;
  // Hard anti-loop guard: never bounce twice on harness re-entry.
  if (field(input, "stop_hook_active", "stopHookActive") === true) return;
  const sessionId = sessionIdOf(input, process.env);
  if (sessionId === undefined) return;
  if (offlineGrant(sessionId, { env: process.env })) return;

  const rawSession = String(sessionId ?? "");
  const fallbackAgent =
    rawSession.startsWith("subagent_agent_") ||
    rawSession.startsWith("sess_subagent_agent_") ||
    zcodeSessionKey(rawSession).startsWith("workflow_")
      ? rawSession
      : "";
  const rawAgent = firstNonEmptyString(
    textField(input, "agent_id", "agentId"),
    textField(input, "agent_type", "agentName"),
    fallbackAgent,
  );
  const agentId = rawAgent ? sanitizeLabel(rawAgent, 128) : undefined;

  const finalResponse = firstNonEmptyString(
    textField(input, "last_assistant_message", "lastAssistantMessage"),
    textField(input, "final_response", "finalResponse"),
    textField(input, "assistant_response", "assistantResponse"),
    textField(input, "message", "message"),
  );
  let userPrompt = firstNonEmptyString(textField(input, "user_prompt", "userPrompt"));
  if (!userPrompt) {
    try {
      const dataDir = pluginDataDir(process.env);
      const prompts = readPrompts(dataDir, sessionId);
      if (prompts.length > 0) {
        const last = prompts[prompts.length - 1];
        if (typeof last?.text === "string" && last.text.trim() !== "") {
          userPrompt = last.text;
        }
      }
    } catch {
      // Optional prompt context never fails Stop hook.
    }
  }

  const headers = correlationHeaders(process.env);
  const terminalKey = firstNonEmptyString(
    textField(input, "terminal_key", "terminalKey"),
    headers["X-ModelWarden-Terminal-Id"],
  );
  const body = {
    client: CLIENT,
    session_id: sessionId,
    final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
  };
  if (userPrompt) body.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
  if (agentId !== undefined) body.agent_id = agentId;
  if (terminalKey) body.terminal_key = terminalKey;

  const settings = resolveSettings(process.env);
  const timeoutMs = resolveStopTimeoutMs(process.env);
  const result = await requestWithFailover(settings, "POST", "/v1/hooks/stop", {
    body,
    sessionId,
    timeoutMs,
    headers,
    filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
    env: process.env,
  });
  if (result?.response?.status !== 200) return;
  if (!trustedForAllow(result?.endpoint?.baseUrl ?? settings.baseUrl)) return;
  let answer;
  try {
    answer = JSON.parse(result.response.body);
  } catch {
    return;
  }
  if (
    answer &&
    typeof answer === "object" &&
    answer.action === "bounce" &&
    typeof answer.challenge === "string" &&
    answer.challenge.trim() !== ""
  ) {
    await new Promise((resolve) => {
      process.stdout.write(`${JSON.stringify({ decision: "block", reason: answer.challenge.trim() })}\n`, resolve);
    });
  }
}

let exited = false;
let stopTimer;
function exitWithFlush() {
  if (exited) return;
  exited = true;
  if (stopTimer) {
    clearTimeout(stopTimer);
    stopTimer = undefined;
  }
  if (process.stdout.writableLength > 0) {
    process.stdout.write("", () => process.exit(0));
  } else {
    process.exit(0);
  }
}

function isEntryModule() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryModule()) {
  process.stdout.on("error", () => {});
  const stopTimeoutMs = resolveStopTimeoutMs(process.env);
  stopTimer = setTimeout(() => exitWithFlush(), stopTimeoutMs + 500);
  stopTimer.unref();
  main().then(
    () => exitWithFlush(),
    () => exitWithFlush(),
  );
}
