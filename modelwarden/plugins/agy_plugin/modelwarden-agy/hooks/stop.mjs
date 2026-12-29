#!/usr/bin/env node
// ModelWarden Antigravity plugin: Stop hook (Completion Guard & lease release).
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
//
// Antigravity's native Stop hook contract (agy-customizations/docs/hooks.md):
// - Input carries `conversationId`, `continuationActive`, `terminationReason`,
//   `transcriptPath`, `lastUserInput`, and optional `lastAssistantMessage` / `agent_id`.
// - Output `{ "decision": "continue", "reason": challenge }` blocks the stop
//   and re-enters the agent loop; `{}` allows the agent to stop cleanly.
//
// Strictly fail-open invariants:
// 1. Unreachable proxy, timeout (<= 10 s default, <= 30 s max), non-200, invalid
//    JSON, or any error prints `{}` and exits 0 without blocking the turn.
// 2. Hard anti-loop guard: `continuationActive === true` or
//    `stop_hook_active === true` prints `{}` and exits 0 immediately.
// 3. Subagent isolation: forwards sanitized `agent_id` when present.
// 4. UTF-8 safe truncation: `final_response` and `user_prompt` <= 16 KiB UTF-8.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  HOOK_CLIENT,
  correlationHeaders,
  effectiveOfflineMode,
  readTranscriptContext,
  requestWithFailover,
  resolveAttribution,
  resolveSettings,
  sanitizeLabel,
  trustedForAllow,
  validSessionId,
} from "./common.mjs";

export const STOP_HTTP_TIMEOUT_MS = 10_000;
export const STOP_MAX_TIMEOUT_MS = 30_000;
export const STOP_FINAL_RESPONSE_MAX_BYTES = 16 * 1024;

const NON_BOUNCE_TERMINATION_REASONS = new Set([
  "USER_CANCELED",
  "ERROR",
  "MAX_INVOCATIONS",
  "MAX_FORCED_INVOCATIONS",
  "MAX_TOKEN_BUDGET_EXCEEDED",
  "TERMINAL_CUSTOM_HOOK",
]);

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

function latestAssistantMessage(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i];
    if (msg?.role === "assistant" && typeof msg.content === "string") {
      const trimmed = msg.content.trim();
      if (trimmed !== "" && !trimmed.startsWith("[tool call ")) return trimmed;
    }
  }
  return "";
}

function latestUserMessage(messages) {
  if (!Array.isArray(messages)) return "";
  for (let i = messages.length - 1; i >= 0; i -= 1) {
    const msg = messages[i];
    if (msg?.role === "user" && typeof msg.content === "string" && msg.content.trim() !== "") {
      return msg.content.trim();
    }
  }
  return "";
}

let written = false;
let stopTimer;
function finish(output = {}) {
  if (written) return;
  written = true;
  if (stopTimer) {
    clearTimeout(stopTimer);
    stopTimer = undefined;
  }
  try {
    process.stdout.write(`${JSON.stringify(output)}\n`, () => process.exit(0));
  } catch {
    process.exit(0);
  }
}

process.stdout.on("error", () => {});

async function main() {
  const input = JSON.parse(readFileSync(0, "utf8"));
  if (!input || typeof input !== "object" || Array.isArray(input)) return finish({});
  // Hard anti-loop guard: Antigravity sets `continuationActive: true` on a
  // re-entered turn; also honor standard `stop_hook_active` / `stopHookActive`.
  if (
    input.continuationActive === true ||
    input.stop_hook_active === true ||
    input.stopHookActive === true
  ) {
    return finish({});
  }

  const rawConversationId = firstNonEmptyString(input.conversationId, input.session_id, input.sessionId);
  const ownSessionId = validSessionId(rawConversationId);
  const attribution = resolveAttribution(ownSessionId, process.env);
  if (!attribution) return finish({});
  if (ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)) return finish({});

  const settings = resolveSettings(process.env);
  const explicitAgentId = sanitizeLabel(firstNonEmptyString(input.agent_id, input.agentId), 128);
  const agentId = explicitAgentId ?? attribution.agentId;

  let finalResponse = firstNonEmptyString(
    input.lastAssistantMessage,
    input.last_assistant_message,
    input.final_response,
    input.finalResponse,
    input.assistant_response,
    input.message,
  );
  let userPrompt = firstNonEmptyString(input.lastUserInput, input.user_prompt, input.userPrompt);
  const transcriptPath = firstNonEmptyString(input.transcriptPath, input.transcript_path);
  if ((!finalResponse || !userPrompt) && settings.sendContext && transcriptPath) {
    try {
      const messages = readTranscriptContext(transcriptPath, { lastUserInput: userPrompt || undefined });
      if (!finalResponse) finalResponse = latestAssistantMessage(messages);
      if (!userPrompt) userPrompt = latestUserMessage(messages);
    } catch {
      // Optional transcript read never fails Stop hook.
    }
  }

  const headers = correlationHeaders(process.env);
  const terminalKey = firstNonEmptyString(
    input.terminal_key,
    input.terminalKey,
    headers["X-ModelWarden-Terminal-Id"],
  );
  const body = {
    client: HOOK_CLIENT,
    session_id: attribution.sessionId,
    final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
  };
  if (userPrompt) body.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
  if (agentId !== undefined) body.agent_id = agentId;
  if (terminalKey) body.terminal_key = terminalKey;

  const timeoutMs = resolveStopTimeoutMs(process.env);
  const result = await requestWithFailover(settings, "POST", "/v1/hooks/stop", {
    body,
    sessionId: attribution.sessionId,
    conversationId: ownSessionId,
    timeoutMs,
    cacheOnly: true,
    headers,
    filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
    shouldContinue: () => !(ownSessionId && effectiveOfflineMode(HOOK_CLIENT, ownSessionId)),
  });
  if (result?.skipped || result?.response?.status !== 200) return finish({});
  if (!trustedForAllow(result?.endpoint?.baseUrl ?? settings.baseUrl)) return finish({});

  // Never bounce a turn that already ended due to user cancel, error, or budget cap.
  if (
    typeof input.terminationReason === "string" &&
    NON_BOUNCE_TERMINATION_REASONS.has(input.terminationReason)
  ) {
    return finish({});
  }

  let answer;
  try {
    answer = JSON.parse(result.response.body);
  } catch {
    return finish({});
  }
  if (
    answer &&
    typeof answer === "object" &&
    answer.action === "bounce" &&
    typeof answer.challenge === "string" &&
    answer.challenge.trim() !== ""
  ) {
    return finish({ decision: "continue", reason: answer.challenge.trim() });
  }
  return finish({});
}

function isEntryModule() {
  try {
    return realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryModule()) {
  const stopTimeoutMs = resolveStopTimeoutMs(process.env);
  stopTimer = setTimeout(() => finish({}), stopTimeoutMs + 500);
  stopTimer.unref();
  main().then(
    () => finish({}),
    () => finish({}),
  );
}
