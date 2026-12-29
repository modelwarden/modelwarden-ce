#!/usr/bin/env node
// ModelWarden Claude Code plugin: tool-outcome report (PostToolUse,
// PostToolUseFailure, PermissionDenied).
//
// CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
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

import path from "node:path";
import {
  MAX_OUTCOME_RESPONSE_BYTES,
  OUTCOME_HTTP_TIMEOUT_MS,
  OUTPUT_REDACTION_MAX_BYTES,
  OUTPUT_REDACTION_TIMEOUT_MS,
  askMarkerName,
  correlationHeaders,
  finishAskMarker,
  hasAnyFailClosedOutputRedaction,
  isCodexHook,
  isHarnessOnlyTool,
  isPlainObject,
  markerRoot,
  outputRedactionFile,
  readBoundedStdin,
  readOutputRedactionState,
  reportOffline,
  requestWithFailover,
  resolveSettings,
  sanitizeLabel,
  sweepHookBudgets,
  trustedForAllow,
} from "./common.mjs";

const OUTCOME_BY_EVENT = {
  PostToolUse: "ran",
  PostToolUseFailure: "failed",
  PermissionDenied: "denied",
};

function optionalString(value) {
  return typeof value === "string" && value !== "" ? value : undefined;
}

let finished = false;
let failClosed = false;
let afterAnswer;
let hardTimer;

function clearHardTimer() {
  if (hardTimer !== undefined) {
    clearTimeout(hardTimer);
    hardTimer = undefined;
  }
}

function finish(obj) {
  if (finished) return;
  finished = true;
  clearHardTimer();
  const done = () => {
    try { afterAnswer?.(); } catch { /* best effort */ }
    process.exit(0);
  };
  if (obj === undefined) {
    done();
    return;
  }
  try {
    process.stdout.write(`${JSON.stringify(obj)}\n`, done);
  } catch {
    done();
  }
}

function emitBlock(reason) {
  finish({ decision: "block", reason });
}

function onFatal() {
  if (failClosed) emitBlock("ModelWarden output redaction failed closed: internal hook error.");
  else finish();
}

process.stdout.on("error", () => {});
process.stderr.on("error", () => {});
process.on("uncaughtException", onFatal);
process.on("unhandledRejection", onFatal);

hardTimer = setTimeout(() => {
  if (failClosed) emitBlock("ModelWarden output redaction failed closed: local proxy timed out.");
  else finish();
}, OUTCOME_HTTP_TIMEOUT_MS + 500).unref();

async function main() {
  if (isCodexHook(process.env)) return;
  let input;
  try {
    input = JSON.parse(readBoundedStdin());
  } catch (error) {
    if (hasAnyFailClosedOutputRedaction(process.env)) {
      failClosed = true;
      emitBlock(
        error?.code === "STDIN_TOO_LARGE"
          ? "ModelWarden output redaction failed closed: tool-outcome payload exceeded input limit."
          : "ModelWarden output redaction failed closed: tool-outcome payload could not be parsed.",
      );
    }
    return;
  }
  if (!isPlainObject(input)) {
    if (hasAnyFailClosedOutputRedaction(process.env)) {
      failClosed = true;
      emitBlock("ModelWarden output redaction failed closed: invalid tool-outcome payload.");
    }
    return;
  }
  const sessionId = typeof input.session_id === "string" && input.session_id !== "" ? input.session_id : undefined;
  if (!sessionId) {
    if (hasAnyFailClosedOutputRedaction(process.env)) {
      failClosed = true;
      emitBlock("ModelWarden output redaction failed closed: missing session_id in tool-outcome payload.");
    }
    return;
  }
  // Offline mode: ModelWarden saw no call, so there is nothing to report.
  // Silent: tool-outcome must never emit JSON onto stdout (invariant 1).
  if (reportOffline("claude-code", sessionId, process.env, { silent: true })) return;
  // Harness-only tools were never checked, so there is nothing to report.
  if (isHarnessOnlyTool(input.tool_name)) return;
  let redaction;
  try {
    const redactionState = readOutputRedactionState(sessionId, process.env);
    if (redactionState.state === "error") {
      // R5-3: unreadable/corrupt redaction policy fails closed.
      failClosed = true;
      emitBlock("ModelWarden output redaction failed closed: redaction policy could not be read.");
      return;
    }
    redaction = redactionState.policy;
  } catch {
    failClosed = true;
    emitBlock("ModelWarden output redaction failed closed: redaction policy could not be read.");
    return;
  }
  failClosed = redaction?.fail_policy === "fail_closed";
  if (redaction) {
    const file = outputRedactionFile(sessionId, process.env);
    if (file) {
      const dir = path.dirname(file);
      afterAnswer = () => sweepHookBudgets(dir, Date.now());
    }
  }
  const outcome = Object.hasOwn(OUTCOME_BY_EVENT, input.hook_event_name)
    ? OUTCOME_BY_EVENT[input.hook_event_name]
    : undefined;
  if (!outcome) {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: invalid tool-outcome event.");
    return;
  }
  let markerUnconsumed = false;
  let markerStatus = "consumed";
  try {
    markerUnconsumed = finishAskMarker(markerRoot(process.env), {
      sessionId,
      agentId: sanitizeLabel(input.agent_id, 128),
      toolName: input.tool_name,
      toolInput: input.tool_input ?? null,
      toolUseId: askMarkerName(input.tool_use_id),
    });
    markerStatus = markerUnconsumed ? "unconsumed" : "consumed";
  } catch {
    markerUnconsumed = false;
    markerStatus = "unknown";
  }
  let settings;
  try {
    settings = resolveSettings(process.env);
  } catch {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: settings could not be resolved.");
    return;
  }
  const baseBody = {
    client: "claude-code",
    session_id: sessionId,
    tool_use_id: sanitizeLabel(input.tool_use_id, 256),
    tool_name: optionalString(input.tool_name),
    outcome,
    ...(markerUnconsumed ? { marker_unconsumed: true } : {}),
    ...(markerStatus === "unknown" ? { marker_status: "unknown" } : {}),
  };

  let scanPayload;
  if (redaction) {
    if (outcome === "ran" && input.tool_response !== undefined) {
      scanPayload = input.tool_response;
    } else if (outcome === "failed") {
      const hasResp = input.tool_response !== undefined;
      const hasErr = typeof input.error === "string" && input.error !== "";
      if (hasResp && hasErr) scanPayload = { tool_response: input.tool_response, error: input.error };
      else if (hasResp) scanPayload = input.tool_response;
      else if (typeof input.error === "string") scanPayload = input.error;
    }
  }

  // Default-off path (or no output to scan): preserve identifiers-only, silent, cacheOnly behavior.
  if (!redaction || scanPayload === undefined) {
    await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: baseBody,
      sessionId,
      timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      shouldContinue: () => !reportOffline("claude-code", sessionId, process.env, { silent: true }),
    });
    return;
  }

  let payloadBytes = Infinity;
  try {
    payloadBytes = typeof scanPayload === "string"
      ? Buffer.byteLength(scanPayload, "utf8")
      : Buffer.byteLength(JSON.stringify(scanPayload), "utf8");
  } catch {
    payloadBytes = Infinity;
  }
  if (payloadBytes > OUTPUT_REDACTION_MAX_BYTES) {
    if (failClosed) {
      emitBlock("ModelWarden blocked this tool output: exceeded 512 KiB redaction inspection limit under fail-closed policy.");
      return;
    }
    await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: baseBody,
      sessionId,
      timeoutMs: OUTCOME_HTTP_TIMEOUT_MS,
      cacheOnly: true,
      headers: correlationHeaders(process.env),
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      shouldContinue: () => !reportOffline("claude-code", sessionId, process.env, { silent: true }),
    });
    return;
  }

  clearHardTimer();
  hardTimer = setTimeout(() => {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: local proxy timed out.");
    else finish();
  }, OUTPUT_REDACTION_TIMEOUT_MS + 1000).unref();

  let result;
  try {
    result = await requestWithFailover(settings, "POST", "/v1/hooks/tool-outcome", {
      body: { ...baseBody, tool_result: scanPayload },
      sessionId,
      timeoutMs: OUTPUT_REDACTION_TIMEOUT_MS,
      maxResponseBytes: MAX_OUTCOME_RESPONSE_BYTES,
      cacheOnly: false,
      headers: correlationHeaders(process.env),
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      shouldContinue: () => !reportOffline("claude-code", sessionId, process.env, { silent: true }),
    });
  } catch {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: local proxy could not be reached.");
    return;
  }
  if (!trustedForAllow(result?.endpoint?.baseUrl ?? settings.baseUrl)) {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: endpoint refused by transport trust policy.");
    return;
  }
  const response = result?.response;
  if (!response || response.status !== 200) {
    if (failClosed) emitBlock(`ModelWarden output redaction failed closed: proxy returned HTTP ${response?.status ?? "error"}.`);
    return;
  }
  let answer;
  try {
    answer = JSON.parse(response.body);
  } catch {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: unreadable proxy response.");
    return;
  }
  if (!isPlainObject(answer)) {
    if (failClosed) emitBlock("ModelWarden output redaction failed closed: unreadable proxy response.");
    return;
  }
  if (answer.extension_action === "redact") {
    const rc = answer.redacted_content;
    const validType = typeof rc === "string" || isPlainObject(rc) || Array.isArray(rc);
    let rcBytes = Infinity;
    if (validType) {
      try {
        rcBytes = typeof rc === "string"
          ? Buffer.byteLength(rc, "utf8")
          : Buffer.byteLength(JSON.stringify(rc), "utf8");
      } catch {
        rcBytes = Infinity;
      }
    }
    if (rc !== undefined && validType && rcBytes <= MAX_OUTCOME_RESPONSE_BYTES) {
      if (outcome === "ran") {
        finish({
          hookSpecificOutput: {
            hookEventName: "PostToolUse",
            updatedToolOutput: rc,
          },
        });
      } else {
        emitBlock(
          typeof rc === "string" && rc !== ""
            ? rc
            : "ModelWarden redacted sensitive credentials from this failed tool output.",
        );
      }
    } else if (failClosed) {
      emitBlock("ModelWarden output redaction failed closed: invalid redacted proxy response.");
    }
  } else if (answer.extension_action === "block") {
    if (answer.redacted_content !== undefined) {
      if (failClosed) emitBlock("ModelWarden output redaction failed closed: contradictory proxy response.");
      return;
    }
    emitBlock(
      typeof answer.extension_block_reason === "string" && answer.extension_block_reason !== ""
        ? answer.extension_block_reason
        : "ModelWarden blocked this tool output because it contained sensitive credentials.",
    );
  } else if (
    answer.extension_action === "allow"
    || answer.extension_action === "none"
    || (answer.extension_action === undefined && answer.recorded === true)
  ) {
    // Explicit allow/clean response.
    return;
  } else if (failClosed) {
    // R5-2: semantically invalid HTTP 200 fails closed.
    emitBlock("ModelWarden output redaction failed closed: invalid proxy response action.");
  }
}

// Every failure is swallowed on purpose when redaction is off or fail_open (invariant 1).
main().then(
  () => { if (!finished) finish(); },
  onFatal,
);
