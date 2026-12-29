#!/usr/bin/env node
// ModelWarden Claude Code plugin: PreToolUse hook.
//
// CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
//
// Sends the tool call Claude Code is about to run to the local ModelWarden
// proxy (POST /v1/hooks/tool-call) and returns ModelWarden's verdict as Claude
// Code's native permission result. Claude Code's own model traffic is never
// touched; only the hook payload leaves this process.
//
// Invariants (tests: plugins/claude_code_plugin/tests/):
// 1. stdout is empty or exactly one JSON object.
// 2. Never emits permissionDecision "allow": an allowed call gives no
//    permission decision (at most a user-visible systemMessage), so Claude
//    Code's normal permission prompts still apply.
// 3. Every failure (unreachable, timeout, non-200, invalid verdict, bad
//    stdin) denies when fail-closed (the default) and stays silent with a
//    stderr notice when fail_open is set.
// 4. One deadline covers the whole hook (key helper and a 401 retry included):
//    280 s, or 250 s with fail_open, moved by however much the proxy's time
//    for a call (T, `hook_budget_ms`, kept per session) exceeds 240 s, and at
//    most the hook timeout in hooks.json (3600 s) less 10 s, so this fail
//    policy is applied before Claude Code's own timeout. Each request declares
//    what is left of it (`client_deadline_ms`), so the proxy answers before
//    it. hooks.json sets "onFailure": "block", so on Claude Code
//    2.1.295+ a hook that cannot start or times out blocks the call (older
//    versions ignore the field and let the call run). A failed 401 retry is a
//    plain failure, never "unreachable": the proxy answered the first request.
// 5. The client key is sent as a Bearer header only when set; never printed.
// 6. A key from client_key_helper that the proxy rejects (HTTP 401) is
//    refreshed once: the cached key is dropped, the helper runs again and the
//    call is retried. Any other 401 applies the fail policy.
// 7. With send_context on (the default), the recent user/assistant messages
//    of the session transcript go with the call as judge context, the user's
//    newest words and a subagent's task whole (owner #20231); the proxy's
//    judge budget decides what the judge reads. Tool results and the
//    transcript path itself are never sent; an unreadable transcript just
//    sends no context.
// 8. An optional `details` object on the verdict (rule, Judge action/risk and
//    reasoning, audit link) enriches the dialog text; without it the dialog
//    shows `reason` as before. The decision itself never depends on details.
// 9. Before printing `ask`, the hook writes the call's ask marker (written,
//    synced and closed first), so the PermissionRequest hook can list the
//    same call on the ModelWarden Approvals page. If the marker cannot be
//    written the call is denied, even with fail_open. Any other verdict
//    clears unclaimed markers of the same call.
// 10. With send_host_identity on (the default), the call also carries this
//    machine's host name as the OS reports it (`host`) and Claude Code's
//    project root from CLAUDE_PROJECT_DIR (`project_dir`, only when set), so
//    the dashboard can tell terminals and machines apart. Both are display
//    only, never verdict inputs. CLAUDE_PROJECT_DIR is the only environment
//    value read for the payload; a missing or empty value is left out. Off
//    sends neither; `cwd`, `agent_id` and `agent_type` are sent either way.
// 11. A `license_warning` the proxy marks due and a verdict `notice` reach the
//    user as top-level `systemMessage`: one unchanged warning at most hourly
//    per machine, from state in the plugin's data directory. Neither changes
//    the decision.
// 12. Offline while ModelWarden is down (off by default): only when the
//    request failed because the proxy was unreachable (refused, or a timeout
//    before the socket connected) does the fail-closed path consult this
//    session's local Offline note, which only the user's typed
//    /modelwarden-cc:offline writes, and only under the proxy's opt-in policy.
//    A valid note lets the call through with a stderr line saying so. Every
//    answered reply removes the note. An HTTP status, a DNS error, or a
//    timeout or reset after connecting never consults it, and fail_open is
//    applied first.

import path from "node:path";
import {
  CONTEXT_LATEST_REQUESTS_MARK,
  CONTEXT_RECORDS_MARK,
  PLUGIN_VERSION,
  allowOfflineNote,
  askHoldNotice,
  readBoundedStdin,
  askMarkerName,
  boundedReason,
  correlationHeaders,
  describeNetworkError,
  endOfflineNote,
  explainDetails,
  formatStructuredReason,
  holdSeconds,
  hostIdentity,
  isCodexHook,
  isHarnessOnlyTool,
  log,
  markerRoot,
  obtainClientKey,
  displayProxyAddress,
  fitContextToBody,
  hookBudgetFile,
  isPlainObject,
  keepHookBudgetLater,
  normalizeOutputRedaction,
  outputRedactionFile,
  preToolUseWaitMs,
  prepareRequest,
  readHookBudget,
  readOutputRedaction,
  reportOffline,
  touchesProtectedSelfState,
  readTranscriptContext,
  requestWithFailover,
  resolveSettings,
  sameOutputRedaction,
  sanitizeLabel,
  sweepAskMarkers,
  takeLicenseWarning,
  trustedForAllow,
  unreachableKind,
  validHookBudget,
  writeAskMarker,
  writeJson,
  writeOutputRedactionFile,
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
      failOpen = FAIL_OPEN_VALUES.has(String(env?.CLAUDE_PLUGIN_OPTION_FAIL_OPEN ?? "").trim().toLowerCase());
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

function decision(kind, reason, systemMessage) {
  const output = {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: kind,
      permissionDecisionReason: boundedReason(reason),
    },
  };
  if (systemMessage !== undefined) output.systemMessage = systemMessage;
  return output;
}

/** The user-visible line(s) for a verdict: its licence warning when due, and
 *  a notice. Neither is a decision. */
function userMessage(verdict) {
  const warning = takeLicenseWarning(verdict?.license_warning);
  const notice =
    typeof verdict?.notice === "string" && verdict.notice.trim() !== ""
      ? boundedReason(verdict.notice)
      : undefined;
  return [warning, notice].filter((text) => text !== undefined).join("\n") || undefined;
}

function fail(settings, why, offline) {
  if (settings?.failOpen) {
    log(`could not check this tool call (${why}); fail_open is set, so it is not blocked`);
    return;
  }
  // Only an unreachable proxy can leave an unsigned local Offline note in
  // force; the caller passes it only when the classifier said so.
  const note = offline === undefined ? undefined : allowOfflineNote("claude-code", offline.sessionId, process.env);
  if (note !== undefined) {
    // The transcript shows that this call ran without ModelWarden checks.
    log(
      `ModelWarden is unreachable (${why}); the local Offline note is in force until ${new Date(note.expiresAt * 1000).toISOString()}, so this tool call is not checked`,
    );
    return;
  }
  emitJson(
    decision(
      "deny",
      `ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).`,
    ),
  );
}

function optionalString(value) {
  return typeof value === "string" && value !== "" ? value : undefined;
}

/** A failure to obtain the client key (not a network failure). */
class KeyError extends Error {}

function allowInsecureHttp(env = process.env) {
  return FAIL_OPEN_VALUES.has(String(env?.MODELWARDEN_ALLOW_INSECURE_HTTP ?? "").trim().toLowerCase());
}

async function send(settings, target, payload, refresh, headers, deadline) {
  const insecureAllowed = allowInsecureHttp(process.env);
  return requestWithFailover(settings, "POST", "/v1/hooks/tool-call", {
    buildBody: (timeoutMs) => {
      payload.client_deadline_ms = Math.max(1, Math.floor(timeoutMs));
      return payload;
    },
    sessionId: payload.session_id,
    deadline,
    headers,
    target: target?.cap ?? target,
    pinnedEndpointIndex: refresh ? target?.endpointIndex : undefined,
    refresh,
    retry401: false,
    softRestartRetry: !refresh,
    ...(!insecureAllowed ? { filterEndpoint: (ep) => trustedForAllow(ep.baseUrl) } : {}),
    shouldContinue: () => !reportOffline("claude-code", payload.session_id),
    onKeyError: (error) => new KeyError(error.message),
  });
}

/** This check's verdict T ({sessionId, budget}), kept after the answer. */
let received;

async function main() {
  const started = Date.now();
  if (isCodexHook(process.env)) return;
  armBelt(preToolUseWaitMs(undefined, undefined) + BELT_GRACE_MS);
  let input;
  try {
    input = JSON.parse(readBoundedStdin());
  } catch (error) {
    fail(
      safeResolveSettings(process.env),
      error?.code === "STDIN_TOO_LARGE"
        ? "the hook input exceeded the byte limit"
        : "the hook input was not valid JSON",
    );
    return;
  }
  if (
    !input ||
    typeof input !== "object" ||
    typeof input.tool_name !== "string" ||
    input.tool_name === "" ||
    typeof input.session_id !== "string" ||
    input.session_id === ""
  ) {
    fail(safeResolveSettings(process.env), "the hook input had no tool name or session ID");
    return;
  }
  // The owner's Offline mode for this session (plan session-modes.md):
  // act as if ModelWarden were not installed. No request, no verdict.
  if (reportOffline("claude-code", input.session_id)) {
    if (touchesProtectedSelfState(input.tool_input)) {
      writeJson(
        preToolUse(
          "deny",
          "Blocked by ModelWarden: self-protection state and session-mode controls remain protected while Offline.",
        ),
      );
    }
    return;
  }
  // Harness-only tools act on Claude Code itself: no check, no network call.
  if (isHarnessOnlyTool(input.tool_name)) return;
  const settings = resolveSettings(process.env);
  const kept = readHookBudget(input.session_id);
  const deadline = started + preToolUseWaitMs(settings, kept);
  armBelt(deadline - Date.now() + BELT_GRACE_MS);
  let target;
  try { target = prepareRequest(settings, "/v1/hooks/tool-call"); }
  catch (error) { fail(settings, error.message); return; }
  if (
    !allowInsecureHttp(process.env) &&
    (!Array.isArray(settings.endpoints) || !settings.endpoints.some((ep) => trustedForAllow(ep.baseUrl)))
  ) {
    fail(
      settings,
      "ModelWarden refuses to send tool calls or API keys over plain HTTP on another host (use https://, loopback, or set MODELWARDEN_ALLOW_INSECURE_HTTP=1)",
    );
    return;
  }
  for (const note of settings.notes) log(note);

  const payload = {
    client: "claude-code",
    plugin_version: PLUGIN_VERSION,
    session_id: input.session_id,
    tool_use_id: sanitizeLabel(input.tool_use_id, 256),
    tool_name: input.tool_name,
    tool_input: input.tool_input ?? null,
    cwd: optionalString(input.cwd),
    agent_id: sanitizeLabel(input.agent_id, 128),
    agent_type: optionalString(input.agent_type),
    permission_mode: optionalString(input.permission_mode),
    // The OS this agent runs on, which picks the judge's read lists (owner
    // #20126). Always sent: it is not host identity and names no machine.
    client_os: process.platform,
  };
  if (settings.sendHostIdentity) Object.assign(payload, hostIdentity(process.env));
  if (settings.sendContext) {
    const messages = readTranscriptContext(input.transcript_path, { agentId: optionalString(input.agent_id) });
    // The transcript context always holds the user's latest request (the
    // plugin pins it first when it is not in the recent window), so it
    // declares the capability: the proxy marks the newest user request for a
    // context that says so (judge_context::LATEST_REQUESTS_KEY). A context
    // that may have dropped the newest request gets no marker, rather than one
    // pointing at an old request (judge event 142f405c).
    if (messages.length > 0) {
      payload.context = { messages, records: CONTEXT_RECORDS_MARK, latest_requests: CONTEXT_LATEST_REQUESTS_MARK };
      // Under the proxy's body limit: only the context shrinks, never the call.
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
    let result = await send(settings, target, payload, false, extraHeaders, deadline);
    if (result.skipped) {
      if (result.skipReason === "offline") return;
      fail(settings, "no cached client key was available");
      return;
    }
    response = result.response;
    activeBaseUrl = result.endpoint?.baseUrl ?? settings.baseUrl;
    if (reportOffline("claude-code", input.session_id)) return;
    if (response.status === 401 && (result.keyKind ?? settings.keySource.kind) === "helper") {
      log("the proxy rejected the helper's client key; running client_key_helper again");
      retried = true;
      const pinned = { cap: result.target, endpointIndex: result.endpointIndex };
      result = await send(settings, pinned, payload, true, extraHeaders, deadline);
      if (result.skipped) {
        if (result.skipReason === "offline") return;
        fail(settings, "no cached client key was available on retry");
        return;
      }
      response = result.response;
    }
  } catch (error) {
    if (reportOffline("claude-code", input.session_id)) return;
    if (error instanceof KeyError) {
      fail(settings, error.message);
    } else if (retried) {
      // The proxy answered the first request (HTTP 401), so a failed retry is
      // no sign that it is offline: the plain fail policy applies, never the
      // Offline note.
      fail(settings, `ModelWarden at ${displayProxyAddress(settings, activeBaseUrl)} did not answer the retry with a new client key: ${describeNetworkError(error)}`);
    } else {
      const kind = unreachableKind(error);
      fail(
        settings,
        `ModelWarden at ${displayProxyAddress(settings, activeBaseUrl)} is unreachable: ${describeNetworkError(error)}`,
        kind === undefined ? undefined : { sessionId: input.session_id, kind },
      );
    }
    return;
  }
  // The proxy answered again: an unsigned local Offline note for this session
  // is over. Removing it and telling the proxy are best effort and never
  // change this call's verdict.
  try {
    await endOfflineNote("claude-code", input.session_id, settings);
  } catch {
    // Never block the call on the report.
  }
  if (response.status === 401) {
    const hint = settings.keySource.hint ?? "check the plugin's client_api_key or client_key_helper";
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
  // The proxy's time for a call and optional output-redaction capability,
  // kept for this session's next check. Only update or clear output_redaction
  // when the verdict came over a trusted transport (loopback HTTP or HTTPS) and
  // explicitly carries the field (omitted fields from config.try_read()
  // contention or older peers preserve the last known policy).
  const responseTrusted = trustedForAllow(activeBaseUrl);
  const keptRedaction = readOutputRedaction(input.session_id);
  const hasExplicitRedaction = responseTrusted && isPlainObject(verdict) && Object.hasOwn(verdict, "output_redaction");
  const isExplicitRedactionOff = hasExplicitRedaction
    && (verdict.output_redaction === null
      || (isPlainObject(verdict.output_redaction) && verdict.output_redaction.mode === "off"));
  const parsedRedaction = hasExplicitRedaction ? normalizeOutputRedaction(verdict.output_redaction) : undefined;
  const shouldUpdateRedaction = parsedRedaction !== undefined || isExplicitRedactionOff;
  if (Date.now() >= deadline) {
    fail(settings, "no verdict in time");
    return;
  }
  if (shouldUpdateRedaction && !sameOutputRedaction(keptRedaction, parsedRedaction)) {
    // Persist synchronously (atomic temp+rename, no directory sweep) before
    // emitting stdout so an immediate back-to-back PostToolUse never races to
    // a stale policy.
    const redactionFile = outputRedactionFile(input.session_id);
    const persisted = redactionFile
      ? writeOutputRedactionFile(
          path.dirname(redactionFile),
          path.basename(redactionFile, ".json"),
          parsedRedaction,
          { sweep: false },
        )
      : false;
    if (!persisted && (parsedRedaction?.fail_policy === "fail_closed" || keptRedaction?.fail_policy === "fail_closed")) {
      emitJson(
        decision(
          "deny",
          "ModelWarden could not persist the fail-closed output redaction policy for this session, so this tool call is blocked.",
          userMessage(verdict),
        ),
      );
      return;
    }
  }
  if (responseTrusted) {
    received = {
      sessionId: input.session_id,
      budget: verdict?.hook_budget_ms,
      kept,
    };
  }
  // `details` is optional (older proxies send none): without it the dialog shows
  // the verdict's `reason` exactly as before.
  const { summary, link } = explainDetails(verdict?.details, activeBaseUrl);
  const denyText = formatStructuredReason(verdict, "ModelWarden safety policy");
  const askText = formatStructuredReason(verdict, "ModelWarden safety policy", { summary });
  const linkSuffix = link ? ` (details: ${link})` : "";
  const markers = markerRoot(process.env);
  const call = {
    sessionId: input.session_id,
    agentId: sanitizeLabel(input.agent_id, 128),
    toolName: input.tool_name,
    toolUseId: askMarkerName(input.tool_use_id),
    toolInput: input.tool_input ?? null,
  };
  if (verdict?.decision !== "ask") {
    try {
      sweepAskMarkers(markers, call);
    } catch {
      // Clearing markers is housekeeping; it never changes the verdict.
    }
  }
  switch (verdict?.decision) {
    case "none": {
      if (!responseTrusted) {
        fail(
          settings,
          "ModelWarden is reached over plain HTTP on another host, so an allow verdict cannot be trusted",
        );
        return;
      }
      const message = userMessage(verdict);
      if (message !== undefined) emitJson({ systemMessage: message });
      return;
    }
    case "deny":
      emitJson(decision("deny", `Blocked by ModelWarden: ${denyText}${linkSuffix}`, userMessage(verdict)));
      return;
    case "ask": {
      const ttl = Number.isInteger(verdict.hold_ttl_secs) && verdict.hold_ttl_secs > 0
        ? verdict.hold_ttl_secs
        : holdSeconds(process.env);
      try {
        sweepAskMarkers(markers);
      } catch {
        // Housekeeping only: a failed sweep never turns the ask into a deny.
      }
      try {
        writeAskMarker(markers, { ...call, holdTtlSecs: ttl });
      } catch (error) {
        // Without its marker the confirmation could wait forever: deny,
        // whatever the fail policy.
        emitJson(
          decision(
            "deny",
            `ModelWarden could not prepare a confirmation for this tool call (${error.message}), so it is blocked.`,
            userMessage(verdict),
          ),
        );
        return;
      }
      emitJson(
        decision(
          "ask",
          `ModelWarden asks for confirmation: ${askText}${linkSuffix}. ${askHoldNotice(ttl, verdict.hold_listed !== false)}`,
          userMessage(verdict),
        ),
      );
      return;
    }
    default:
      fail(settings, "ModelWarden returned an unknown decision");
  }
}

main().then(() => {
  if (belt !== undefined) clearTimeout(belt);
  // After the answer is written: keep the verdict's T for the session's next
  // check (best effort; an old proxy sends none and the built-in wait stays).
  // Never before the answer, so cache I/O can't delay a Deny,
  // and never in this process, so a stalled write can't hold its exit:
  // a detached writer does it, and only when T changed.
  if (received === undefined) return;
  const budget = validHookBudget(received.budget);
  const file = hookBudgetFile(received.sessionId);
  if (budget !== undefined && budget !== received.kept && file) keepHookBudgetLater(file, budget);
}, (error) => {
  if (belt !== undefined) clearTimeout(belt);
  // Last resort: an unexpected exception must still honour the fail policy.
  fail(safeResolveSettings(process.env), `unexpected error: ${error?.message ?? error}`);
});
