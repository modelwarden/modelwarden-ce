#!/usr/bin/env node
// ModelWarden Antigravity plugin: PreToolUse hook.
//
// CANARY: Canonical source is crates/dashboard/assets/agy-plugin/.
//
// Sends every tool call Antigravity is about to run to the local ModelWarden
// proxy (POST /v1/hooks/tool-call) and maps the verdict onto Antigravity's
// native PreToolUse contract:
// - ModelWarden "none"  -> exit 0 with EMPTY stdout (no opinion; Antigravity's
//   normal permission flow applies; NEVER emits "allow" or "{}").
// - ModelWarden "deny"  -> exit 0 with {"decision":"deny","reason":"..."}.
// - ModelWarden "ask"   -> held on the ModelWarden Approvals page by the proxy
//   inside /v1/hooks/tool-call; if an older proxy ever returns "ask", denied
//   (Antigravity's "force_ask" can run unchecked under always-proceed / -p).
//
// Invariants (tests: plugins/agy_plugin/tests/):
// 1. stdout is empty (no opinion) or exactly one {"decision":"deny","reason":...}
//    JSON object. Never emits "allow", "ask", "force_ask", or "{}".
// 2. Fail-closed by default on every error (bad stdin, missing fields,
//    unreachable proxy, timeout, non-200, invalid verdict, refused destination).
//    MODELWARDEN_FAIL_OPEN=1 lets only those failures through with a stderr line.
// 3. One deadline covers the whole hook (key helper and single 401 retry
//    included): 560 s (or 250 s with fail_open), scaled by the session's kept
//    `hook_budget_ms` (T) up to hooks.json's 3600 s timeout less 10 s.
// 4. The client key is sent only in the Authorization Bearer header; never
//    printed, logged, or placed in a reason.
// 5. With send_context on (default), recent user/assistant messages from
//    Antigravity's transcript (plus live `lastUserInput`) go as judge context
//    with NFKD record escaping (`escaped-v2`) and `latest_requests: "1"`.
//    Tool results, `thinking`, and the transcript path are never sent.
// 6. After stdout is written, a changed `hook_budget_ms` is persisted by a
//    detached writer so cache I/O never delays a verdict or stalls process exit.

import { readFileSync } from "node:fs";
import {
  CONTEXT_LATEST_REQUESTS_MARK,
  CONTEXT_RECORDS_MARK,
  HOOK_CLIENT,
  PLUGIN_VERSION,
  allowOfflineNote,
  boundedReason,
  canonicalizeToolCall,
  correlationHeaders,
  describeNetworkError,
  displayProxyAddress,
  endOfflineNote,
  explainDetails,
  fitContextToBody,
  formatStructuredReason,
  hookBudgetFile,
  hostIdentity,
  isHarnessOnlyTool,
  keepHookBudgetLater,
  log,
  obtainClientKey,
  preToolUseWaitMs,
  prepareRequest,
  readHookBudget,
  readTranscriptContext,
  reportOffline,
  touchesProtectedSelfState,
  requestWithFailover,
  requestedHoldSeconds,
  resolveAttribution,
  resolveSettings,
  sanitizeLabel,
  takeLicenseWarning,
  trustedForAllow,
  unreachableKind,
  validHookBudget,
  validSessionId,
  writeJson,
} from "./common.mjs";

const BELT_GRACE_MS = 5_000;
const FAIL_OPEN_VALUES = new Set(["1", "true", "yes", "on"]);
let emitted = false;
let belt;

function emitJson(value) {
  if (emitted) return;
  emitted = true;
  writeJson(value);
}

function exitWithFlush(code = 0) {
  if (process.stdout.writableLength > 0) {
    process.stdout.write("", () => process.exit(code));
  } else {
    process.exit(code);
  }
}

function safeResolveSettings(env = process.env) {
  try {
    return resolveSettings(env);
  } catch {
    let failOpen = false;
    try {
      failOpen = FAIL_OPEN_VALUES.has(String(env?.MODELWARDEN_FAIL_OPEN ?? "").trim().toLowerCase());
    } catch {
      failOpen = false;
    }
    return { failOpen, notes: [] };
  }
}

function armBelt(delayMs) {
  if (belt !== undefined) clearTimeout(belt);
  belt = setTimeout(() => {
    fail(safeResolveSettings(process.env), "no verdict in time");
    exitWithFlush(0);
  }, Math.max(1, Math.floor(delayMs)));
  belt.unref();
}

function denyDecision(reason) {
  return {
    decision: "deny",
    reason: boundedReason(reason),
  };
}

function logUserMessages(verdict) {
  const warning = takeLicenseWarning(verdict?.license_warning);
  if (warning !== undefined) log(warning);
  if (typeof verdict?.notice === "string" && verdict.notice.trim() !== "") {
    log(boundedReason(verdict.notice));
  }
}

function fail(settings, why, offline) {
  if (settings?.failOpen) {
    log(`could not check this tool call (${why}); MODELWARDEN_FAIL_OPEN is set, so it is not blocked`);
    return;
  }
  const note =
    offline === undefined ? undefined : allowOfflineNote(HOOK_CLIENT, offline.sessionId, process.env);
  if (note !== undefined) {
    log(
      `ModelWarden is unreachable (${why}); the local Offline note is in force until ${new Date(note.expiresAt * 1000).toISOString()}, so this tool call is not checked`,
    );
    return;
  }
  emitJson(
    denyDecision(
      `ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).`,
    ),
  );
}

function optionalString(value) {
  return typeof value === "string" && value !== "" ? value : undefined;
}

class KeyError extends Error {}

let received;

async function main() {
  const started = Date.now();
  armBelt(preToolUseWaitMs(undefined, undefined) + BELT_GRACE_MS);
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    fail(safeResolveSettings(process.env), "the hook input was not valid JSON");
    return;
  }
  const toolCall = input && typeof input === "object" ? input.toolCall : undefined;
  const rawToolName = typeof toolCall?.name === "string" ? toolCall.name : "";
  const ownSessionId = validSessionId(input?.conversationId);
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (!rawToolName || !attribution || !ownSessionId) {
    fail(safeResolveSettings(process.env), "the hook input had no tool name or conversation ID");
    return;
  }
  const { sessionId, agentId } = attribution;

  // Only this conversation's own Offline grant counts: an env-sourced
  // MODELWARDEN_PARENT_SESSION is never trusted to bypass checks locally.
  if (reportOffline(HOOK_CLIENT, ownSessionId)) {
    if (touchesProtectedSelfState(toolCall?.args)) {
      writeJson({
        decision: "deny",
        reason: "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
      });
    }
    return;
  }
  if (isHarnessOnlyTool(rawToolName)) return;

  const settings = resolveSettings(process.env);
  const kept = readHookBudget(sessionId);
  const deadline = started + preToolUseWaitMs(settings, kept);
  armBelt(deadline - Date.now() + BELT_GRACE_MS);
  let target;
  if (!settings.endpoints.some((ep) => trustedForAllow(ep.baseUrl))) {
    fail(settings, "no trusted ModelWarden endpoint (HTTPS or loopback HTTP required)");
    return;
  }
  try {
    target = prepareRequest(settings, "/v1/hooks/tool-call");
  } catch (error) {
    fail(settings, error.message);
    return;
  }
  for (const note of settings.notes) log(note);

  const canonical = canonicalizeToolCall(toolCall);
  const payload = {
    client: HOOK_CLIENT,
    plugin_version: PLUGIN_VERSION,
    session_id: sessionId,
    tool_use_id: sanitizeLabel(toolCall?.id, 256),
    tool_name: canonical.name,
    tool_input: canonical.input ?? null,
    cwd: optionalString(input.cwd),
    agent_id: agentId,
    client_os: process.platform,
  };
  if (canonical.unmapped) payload.tool_unmapped = true;
  const holdSecs = requestedHoldSeconds(process.env);
  if (holdSecs !== undefined) payload.hold_secs = holdSecs;
  if (settings.sendHostIdentity) Object.assign(payload, hostIdentity(input));
  if (settings.sendContext) {
    const messages = readTranscriptContext(input.transcriptPath, {
      lastUserInput: optionalString(input.lastUserInput),
    });
    if (messages.length > 0) {
      payload.context = {
        messages,
        records: CONTEXT_RECORDS_MARK,
        // Never mark a subagent's context as carrying the human user's latest request.
        ...(agentId === undefined ? { latest_requests: CONTEXT_LATEST_REQUESTS_MARK } : {}),
      };
      const fitted = fitContextToBody(payload);
      if (fitted.context === undefined) delete payload.context;
      else payload.context = fitted.context;
    }
  }

  const extraHeaders = correlationHeaders(process.env);
  let response;
  let activeBaseUrl = settings.baseUrl;
  let retried = false;
  try {
    const result = await requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
      buildBody: (timeoutMs) => {
        payload.client_deadline_ms = Math.max(1, Math.floor(timeoutMs));
        return payload;
      },
      sessionId,
      conversationId: input?.conversationId,
      deadline,
      headers: extraHeaders,
      target,
      softRestartRetry: true,
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      shouldContinue: () => !reportOffline(HOOK_CLIENT, ownSessionId),
      onKeyError: (error) => new KeyError(error.message),
      onRetry401: () => {
        log("the proxy rejected the helper's client key; running MODELWARDEN_CLIENT_KEY_HELPER again");
        retried = true;
      },
    });
    if (result.skipped) return;
    response = result.response;
    activeBaseUrl = result.endpoint?.baseUrl ?? settings.baseUrl;
    if (reportOffline(HOOK_CLIENT, ownSessionId)) return;
  } catch (error) {
    if (reportOffline(HOOK_CLIENT, ownSessionId)) return;
    if (error instanceof KeyError) {
      fail(settings, error.message);
    } else if (retried) {
      fail(
        settings,
        `ModelWarden at ${displayProxyAddress(settings, activeBaseUrl)} did not answer the retry with a new client key: ${describeNetworkError(error)}`,
      );
    } else {
      const kind = unreachableKind(error);
      fail(
        settings,
        `ModelWarden at ${displayProxyAddress(settings, activeBaseUrl)} is unreachable: ${describeNetworkError(error)}`,
        kind === undefined ? undefined : { sessionId: ownSessionId, kind },
      );
    }
    return;
  }

  try {
    await endOfflineNote(HOOK_CLIENT, ownSessionId, settings);
  } catch {
    // Never block the call on the best-effort report.
  }

  if (response.status === 401) {
    const hint = settings.keySource.hint ?? "check MODELWARDEN_CLIENT_API_KEY or MODELWARDEN_CLIENT_KEY_HELPER";
    fail(settings, `ModelWarden at ${displayProxyAddress(settings, activeBaseUrl)} rejected the client key (HTTP 401); ${hint}`);
    return;
  }
  if (response.status !== 200) {
    fail(settings, `ModelWarden returned HTTP ${response.status}`);
    return;
  }

  let verdict;
  try {
    verdict = JSON.parse(response.body);
  } catch {
    fail(settings, "ModelWarden returned an unreadable verdict");
    return;
  }

  received = { sessionId, budget: verdict?.hook_budget_ms, kept };
  const { summary, link } = explainDetails(verdict?.details, activeBaseUrl);
  const denyText = formatStructuredReason(verdict, "ModelWarden safety policy");
  const askText = formatStructuredReason(verdict, "ModelWarden safety policy", { summary });
  const linkSuffix = link ? ` (details: ${link})` : "";
  logUserMessages(verdict);

  switch (verdict?.decision) {
    case "none":
      // Empty stdout + exit 0: no opinion (Antigravity's own policy applies).
      return;
    case "deny":
      emitJson(denyDecision(`Blocked by ModelWarden: ${denyText}${linkSuffix}`));
      return;
    case "ask":
      // Antigravity hooks wait for confirmation on the ModelWarden Approvals
      // page inside /v1/hooks/tool-call. Never emit force_ask/allow here,
      // because force_ask can run unchecked under always-proceed or -p mode.
      emitJson(
        denyDecision(
          `ModelWarden requires confirmation: ${askText}${linkSuffix}. Blocked because Antigravity hooks confirm through the ModelWarden Approvals page.`,
        ),
      );
      return;
    default:
      fail(settings, "ModelWarden returned an unknown decision");
  }
}

main().then(
  () => {
    if (belt !== undefined) clearTimeout(belt);
    if (received === undefined) return;
    const budget = validHookBudget(received.budget);
    const file = hookBudgetFile(received.sessionId);
    if (budget !== undefined && budget !== received.kept && file) keepHookBudgetLater(file, budget);
  },
  (error) => {
    if (belt !== undefined) clearTimeout(belt);
    fail(safeResolveSettings(process.env), `unexpected error: ${error?.message ?? error}`);
  },
);
