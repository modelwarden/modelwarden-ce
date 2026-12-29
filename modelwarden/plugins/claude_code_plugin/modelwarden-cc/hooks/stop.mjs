#!/usr/bin/env node
// ModelWarden Claude Code plugin: Stop hook (Completion Guard & lease release).
//
// CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
//
// Strictly fail-open: unreachable proxy, timeout, non-200, invalid JSON, or
// any runtime error exits 0 silently without blocking the turn.
//
// Invariants (tests: plugins/claude_code_plugin/tests/):
// 1. Fail-open always: exits 0 cleanly on every transport/timeout/parse/HTTP error.
// 2. Hard anti-loop guard: `stop_hook_active === true` exits 0 immediately.
// 3. Subagent isolation: forwards sanitized `agent_id` when present so subagent
//    stops never release parent file leases or consume parent bounce budget.
// 4. UTF-8 safe truncation: `final_response` and `user_prompt` are truncated on
//    a Unicode codepoint boundary to <= 16 KiB UTF-8 before POSTing.
// 5. On HTTP 200 with `action === "bounce"` and non-empty `challenge`, emits
//    `{"decision":"block","reason":challenge}` and exits 0; otherwise silent exit 0.

import { readFileSync, realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  correlationHeaders,
  isCodexHook,
  readTranscriptContext,
  reportOffline,
  requestWithFailover,
  resolveSettings,
  sanitizeLabel,
  trustedForAllow,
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

async function main() {
  if (isCodexHook(process.env)) return;
  const input = JSON.parse(readFileSync(0, "utf8"));
  if (!input || typeof input !== "object" || Array.isArray(input)) return;
  // Hard anti-loop guard: never bounce twice on harness re-entry.
  if (input.stop_hook_active === true || input.stopHookActive === true) return;
  const sessionId = typeof input.session_id === "string" && input.session_id !== "" ? input.session_id : undefined;
  if (!sessionId) return;
  if (reportOffline("claude-code", sessionId, process.env, { silent: true })) return;

  const settings = resolveSettings(process.env);
  const agentId = sanitizeLabel(input.agent_id, 128);
  let finalResponse = firstNonEmptyString(
    input.last_assistant_message,
    input.final_response,
    input.assistant_response,
    input.message,
  );
  let userPrompt = firstNonEmptyString(input.user_prompt);
  if ((!finalResponse || !userPrompt) && settings.sendContext && typeof input.transcript_path === "string" && input.transcript_path !== "") {
    try {
      const messages = readTranscriptContext(input.transcript_path, { agentId });
      if (!finalResponse) finalResponse = latestAssistantMessage(messages);
      if (!userPrompt) userPrompt = latestUserMessage(messages);
    } catch {
      // Context extraction is optional and must never fail the Stop hook.
    }
  }

  const headers = correlationHeaders(process.env);
  const terminalKey = firstNonEmptyString(input.terminal_key, headers["X-ModelWarden-Terminal-Id"]);
  const body = {
    client: "claude-code",
    session_id: sessionId,
    final_response: truncateUtf8Bytes(finalResponse, STOP_FINAL_RESPONSE_MAX_BYTES),
  };
  if (userPrompt) body.user_prompt = truncateUtf8Bytes(userPrompt, STOP_FINAL_RESPONSE_MAX_BYTES);
  if (agentId !== undefined) body.agent_id = agentId;
  if (terminalKey) body.terminal_key = terminalKey;

  const timeoutMs = resolveStopTimeoutMs(process.env);
  const result = await requestWithFailover(settings, "POST", "/v1/hooks/stop", {
    body,
    sessionId,
    timeoutMs,
    cacheOnly: true,
    headers,
    filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
    shouldContinue: () => !reportOffline("claude-code", sessionId, process.env, { silent: true }),
  });
  if (result?.skipped || result?.response?.status !== 200) return;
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
function exitWithFlush(code = 0) {
  if (exited) return;
  exited = true;
  if (stopTimer) {
    clearTimeout(stopTimer);
    stopTimer = undefined;
  }
  if (process.stdout.writableLength > 0) {
    process.stdout.write("", () => process.exit(code));
  } else {
    process.exit(code);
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
  stopTimer = setTimeout(() => exitWithFlush(0), stopTimeoutMs + 500);
  stopTimer.unref();
  main().then(
    () => exitWithFlush(0),
    () => exitWithFlush(0),
  );
}
