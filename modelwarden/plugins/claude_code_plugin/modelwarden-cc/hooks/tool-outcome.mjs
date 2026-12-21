#!/usr/bin/env node
// ModelWarden Claude Code plugin: tool-outcome report (PostToolUse,
// PostToolUseFailure, PermissionDenied).
//
//
// After a tool call that ModelWarden asked about, Claude Code tells the user's
// choice by which event fires: PostToolUse / PostToolUseFailure when the call
// ran (the user said Yes, or it was allowed anyway), PermissionDenied when the
// user said No. This hook reports that to the local proxy
// (POST /v1/hooks/tool-outcome) so the audit log can link the choice to the
// ask. The proxy ignores outcomes it has no pending ask for.
//
// Invariants (tests: plugins/claude_code_plugin/tests/):
// 1. Informational only: the hook never blocks or alters the tool, and writes
//    nothing to stdout or stderr, whatever happens (no input, no proxy, no key,
//    HTTP error, 404 from an older proxy, timeout).
// 2. The HTTP deadline is short (OUTCOME_HTTP_TIMEOUT_MS), a hard overall
//    deadline ends the process soon after, it never runs the key helper (a
//    cold helper cache skips the report), and the process always exits 0.
// 3. Only identifiers are sent: client, session ID, tool_use_id when the event
//    has one, tool name, the outcome and `marker_unconsumed`. Never tool input
//    or output.
// 5. The call's ask marker ends here. `marker_unconsumed: true` reports an ask
//    whose PermissionRequest hook never claimed it (a tripwire; `claude -p`
//    sessions produce these by design).
// 4. The client key is sent as a Bearer header only when set; never printed.

import { readFileSync } from "node:fs";
import {
  OUTCOME_HTTP_TIMEOUT_MS,
  OUTPUT_REDACTION_MAX_BYTES,
  OUTPUT_REDACTION_TIMEOUT_MS,
  askMarkerName,
  correlationHeaders,
  finishAskMarker,
  isCodexHook,
  isHarnessOnlyTool,
  markerRoot,
  readOutputRedaction,
  reportOffline,
  requestWithFailover,
  resolveSettings,
  sanitizeLabel,
} from "./common.mjs";

const OUTCOME_BY_EVENT = {
  PostToolUse: "ran",
  PostToolUseFailure: "failed",
  PermissionDenied: "denied",
};

function optionalString(value) {
  return typeof value === "string" && value !== "" ? value : undefined;
}

function emitJson(obj) {
  process.stdout.write(`${JSON.stringify(obj)}\n`);
}

let hardTimer = setTimeout(() => process.exit(0), OUTCOME_HTTP_TIMEOUT_MS + 500).unref();

async function main() {
  if (isCodexHook(process.env)) return;
  const input = JSON.parse(readFileSync(0, "utf8"));
  const outcome = OUTCOME_BY_EVENT[input?.hook_event_name];
  if (!outcome || typeof input.session_id !== "string" || input.session_id === "") return;
  // Offline mode: ModelWarden saw no call, so there is nothing to report.
  // Silent: tool-outcome must never emit JSON onto stdout (invariant 1).
  if (reportOffline("claude-code", input.session_id, process.env, { silent: true })) return;
  // Harness-only tools were never checked, so there is nothing to report.
  if (isHarnessOnlyTool(input.tool_name)) return;
  let markerUnconsumed = false;
  try {
    markerUnconsumed = finishAskMarker(markerRoot(process.env), {
      sessionId: input.session_id,
      agentId: sanitizeLabel(input.agent_id, 128),
      toolInput: input.tool_input ?? null,
      toolUseId: askMarkerName(input.tool_use_id),
    });
  } catch {
    markerUnconsumed = false;
  }
  const settings = resolveSettings(process.env);
  const redaction = outcome === "ran" && input.tool_response !== undefined
    ? readOutputRedaction(input.session_id, process.env)
    : undefined;
  const baseBody = {
    client: "claude-code",
    session_id: input.session_id,
    tool_use_id: sanitizeLabel(input.tool_use_id, 256),
    tool_name: optionalString(input.tool_name),
    outcome,
    ...(markerUnconsumed ? { marker_unconsumed: true } : {}),
  };

  // Default-off path: preserve exact identifiers-only, silent, cacheOnly behavior.
  if (!redaction) {
    await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: baseBody,
      sessionId: input.session_id,
      timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
      shouldContinue: () => !reportOffline("claude-code", input.session_id, process.env, { silent: true }),
    });
    return;
  }

  const failClosed = redaction.fail_policy === "fail_closed";
  let payloadBytes = Infinity;
  try {
    payloadBytes = Buffer.byteLength(JSON.stringify(input.tool_response), "utf8");
  } catch {
    payloadBytes = Infinity;
  }
  if (payloadBytes > OUTPUT_REDACTION_MAX_BYTES) {
    if (failClosed) {
      emitJson({
        decision: "block",
        reason: "ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy.",
      });
      return;
    }
    await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: baseBody,
      sessionId: input.session_id,
      timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
      shouldContinue: () => !reportOffline("claude-code", input.session_id, process.env, { silent: true }),
    });
    return;
  }

  if (hardTimer) clearTimeout(hardTimer);
  hardTimer = setTimeout(() => {
    if (failClosed) {
      emitJson({
        decision: "block",
        reason: "ModelWarden output redaction failed closed: local proxy timed out.",
      });
    }
    process.exit(0);
  }, OUTPUT_REDACTION_TIMEOUT_MS + 1000).unref();

  let result;
  try {
    result = await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: { ...baseBody, tool_result: input.tool_response },
      sessionId: input.session_id,
      timeoutMs: OUTPUT_REDACTION_TIMEOUT_MS,
      cacheOnly: false,
      headers: correlationHeaders(process.env),
      shouldContinue: () => !reportOffline("claude-code", input.session_id, process.env, { silent: true }),
    });
  } catch {
    if (failClosed) {
      emitJson({
        decision: "block",
        reason: "ModelWarden output redaction failed closed: local proxy could not be reached.",
      });
    }
    return;
  }
  const response = result?.response;
  if (!response || response.status !== 200) {
    if (failClosed) {
      emitJson({
        decision: "block",
        reason: `ModelWarden output redaction failed closed: proxy returned HTTP ${response?.status ?? "error"}.`,
      });
    }
    return;
  }
  let answer;
  try {
    answer = JSON.parse(response.body);
  } catch {
    if (failClosed) {
      emitJson({
        decision: "block",
        reason: "ModelWarden output redaction failed closed: unreadable proxy response.",
      });
    }
    return;
  }
  if (answer?.extension_action === "redact" && answer.redacted_content !== undefined) {
    emitJson({
      hookSpecificOutput: {
        hookEventName: "PostToolUse",
        updatedToolOutput: answer.redacted_content,
      },
    });
  } else if (answer?.extension_action === "block") {
    emitJson({
      decision: "block",
      reason: typeof answer.extension_block_reason === "string" && answer.extension_block_reason !== ""
        ? answer.extension_block_reason
        : "ModelWarden blocked this tool output because it contained sensitive credentials.",
    });
  }
}

// Every failure is swallowed on purpose (invariant 1).
main().then(
  () => process.exit(0),
  () => process.exit(0),
);
