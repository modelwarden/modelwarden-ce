#!/usr/bin/env node
// ModelWarden Claude Code plugin: PermissionRequest hook.
//
// CANARY: Canonical source is crates/dashboard/assets/claude-code-plugin/.
//
// When ModelWarden's PreToolUse verdict is `ask`, Claude Code shows its
// confirmation dialog and runs this hook alongside it. For ModelWarden's own
// asks, the hook lists the same call on the ModelWarden Approvals page
// (POST /v1/hooks/permission-hold) and waits: the first answer wins.
// - A terminal answer closes the dialog itself ("No" ends this hook).
// - A dashboard approval answers the dialog with `allow` for this one call;
//   a dashboard denial or the hold's expiry answers `deny`.
// - Nobody answers: denied at the deadline, so an agent never waits forever.
//
// Invariants (tests: plugins/claude_code_plugin/tests/):
// 1. stdout is empty or exactly one JSON object; diagnostics go to stderr.
// 2. A dialog that is not ModelWarden's (no ask marker for this call) gets no
//    output at all, at once, whatever the proxy's state: Claude Code's own
//    permission prompts are untouched.
// 3. `allow` only when the proxy answers `allow` (an operator approved this
//    exact call with dashboard authentication on). Never `updatedInput` or
//    `updatedPermissions`.
// 4. For ModelWarden's ask, every failure (unreachable proxy, HTTP error,
//    unreadable answer, crash) denies at the latest at the local deadline;
//    a crash exits 3, which the launcher turns into a deny.
// 5. Timers nest: the hold's TTL (proxy) <= remaining - 5 s < the HTTP wait
//    (remaining + 10 s) < the hard timer (deadline + 15 s, at most 555 s),
//    all below the 600 s hook timeout in hooks.json.
// 6. Only identifiers and the tool input go to the proxy; never the transcript.
// 7. A `license_warning` in the hold's answer reaches the user as top-level
//    `systemMessage` (one unchanged warning at most hourly per machine); the
//    answer itself is unchanged.

import {
  HOLD_DEADLINE_MARGIN_SECS,
  HOLD_HARD_TIMER_GRACE_MS,
  HOLD_HTTP_GRACE_MS,
  MAX_HOLD_SECS,
  MIN_HOLD_SECS,
  boundedReason,
  claimAskMarker,
  correlationHeaders,
  holdDuration,
  holdSeconds,
  readBoundedStdin,
  isCodexHook,
  log,
  markerRoot,
  reportOffline,
  requestWithFailover,
  resolveSettings,
  sanitizeLabel,
  takeLicenseWarning,
  trustedForAllow,
  writeJson,
} from "./common.mjs";

const started = Date.now();
let marked = false;
let answered = false;
let licenseWarning;

function respond(behavior, message) {
  if (answered) return;
  const output = {
    hookSpecificOutput: {
      hookEventName: "PermissionRequest",
      decision: behavior === "allow" ? { behavior: "allow" } : { behavior: "deny", message: boundedReason(message), interrupt: false },
    },
  };
  const warning = takeLicenseWarning(licenseWarning);
  if (warning !== undefined) output.systemMessage = warning;
  try {
    writeJson(output);
    answered = true;
  } catch (error) {
    crashed(error);
  }
}

const EXPIRED = (seconds) =>
  `Not answered within ${holdDuration(seconds)}; denied. This call cannot be approved later; do not retry unless the user asks.`;
const QUEUED =
  "Queued on the ModelWarden Approvals page; if it was approved there while you waited, retry the identical call.";
const NOT_HELD = "ModelWarden could not hold this confirmation; denied.";

// A crash of a marked call denies (exit 3 -> the launcher prints a deny).
function crashed(error) {
  log(`permission hook failed: ${error?.message ?? error}`);
  process.exit(marked && !answered ? 3 : 0);
}
process.on("uncaughtException", crashed);
process.on("unhandledRejection", crashed);

function exitWithFlush(code = 0) {
  if (process.stdout.writableLength > 0) {
    process.stdout.write("", () => process.exit(code));
  } else {
    process.exit(code);
  }
}

/** Wait until `deadlineMs` (epoch), then deny with `message`. */
function denyAt(deadlineMs, message) {
  const delay = Math.max(0, deadlineMs - Date.now());
  setTimeout(() => {
    respond("deny", message);
    exitWithFlush(0);
  }, delay);
}

async function main() {
  if (isCodexHook(process.env)) return;
  let rawInput;
  try {
    rawInput = readBoundedStdin();
  } catch (error) {
    if (error?.code === "STDIN_TOO_LARGE") {
      log("permission hook input exceeded the byte limit");
      return;
    }
    throw error;
  }
  const input = JSON.parse(rawInput);
  if (
    !input ||
    typeof input !== "object" ||
    typeof input.session_id !== "string" ||
    input.session_id === "" ||
    typeof input.tool_name !== "string" ||
    input.tool_name === ""
  ) {
    return;
  }
  // Offline mode: ModelWarden asked nothing, so Claude Code's own dialog stands.
  // Silent: never emit systemMessage JSON onto PermissionRequest stdout.
  if (reportOffline("claude-code", input.session_id, process.env, { silent: true })) return;
  const agentId = sanitizeLabel(input.agent_id, 128);
  let claim;
  try {
    claim = claimAskMarker(markerRoot(process.env), {
      sessionId: input.session_id,
      agentId,
      toolName: input.tool_name,
      toolInput: input.tool_input ?? null,
    });
  } catch (error) {
    // R5-5: unreadable/corrupt marker state must deny (exit 3), never silently exit 0.
    marked = true;
    crashed(error);
    return;
  }
  if (claim === undefined) return; // Claude Code's own dialog: silent.
  marked = true;

  // The hold time the dialog named (from the ask's marker) keeps its promise:
  // the proxy holds exactly that long (it stops the margin before the
  // deadline sent), and the local deadline denies just after it even when the
  // proxy never answers. A shorter MODELWARDEN_HOLD_SECS still wins.
  const configured = process.env.MODELWARDEN_HOLD_SECS ? holdSeconds(process.env) : undefined;
  let holdSecs = Number.isInteger(claim.holdTtlSecs)
    ? Math.min(
        Math.min(Math.max(claim.holdTtlSecs, MIN_HOLD_SECS), MAX_HOLD_SECS) + HOLD_DEADLINE_MARGIN_SECS,
        configured ?? Number.MAX_SAFE_INTEGER,
      )
    : holdSeconds(process.env);
  let deadline = started + holdSecs * 1000;
  // Never later than the hook's own budget, whatever happens below.
  setTimeout(() => {
    respond("deny", NOT_HELD);
    exitWithFlush(0);
  }, holdSecs * 1000 + HOLD_HARD_TIMER_GRACE_MS).unref();

  if (claim.kind === "unmatched") {
    // ModelWarden's ask, but its input changed on the way: never approvable.
    denyAt(deadline, NOT_HELD);
    return;
  }

  const settings = resolveSettings(process.env);
  if (!settings.endpoints.some((ep) => trustedForAllow(ep.baseUrl))) {
    // Plain HTTP to another machine could be rewritten into an `allow`: no
    // hold, the terminal dialog alone decides.
    log("ModelWarden is reached over plain HTTP on another host; no Approvals hold for this confirmation");
    denyAt(deadline, NOT_HELD);
    return;
  }
  let answer;
  try {
    const remaining = Math.max(0, deadline - Date.now());
    const result = await requestWithFailover(settings, "POST", "/v1/hooks/permission-hold", {
      buildBody: () => ({
        client: "claude-code",
        session_id: input.session_id,
        agent_id: agentId,
        tool_name: input.tool_name,
        tool_input: input.tool_input ?? null,
        remaining_ms: Math.max(0, deadline - Date.now()),
      }),
      sessionId: input.session_id,
      timeoutMs: remaining + HOLD_HTTP_GRACE_MS,
      headers: correlationHeaders(process.env),
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      shouldContinue: () => !reportOffline("claude-code", input.session_id, process.env, { silent: true }),
    });
    if (result.skipped) {
      if (result.skipReason === "offline") {
        answered = true;
        return;
      }
      // R7-25: a cache-only key miss on a marked ask is not an authority decision.
      denyAt(deadline, NOT_HELD);
      return;
    }
    const { response } = result;
    if (response.status !== 200) throw new Error(`HTTP ${response.status}`);
    answer = JSON.parse(response.body);
    if (reportOffline("claude-code", input.session_id, process.env, { silent: true })) { answered = true; return; }
    licenseWarning = answer?.license_warning;
  } catch (error) {
    if (reportOffline("claude-code", input.session_id, process.env, { silent: true })) { answered = true; return; }
    log(`could not hold this confirmation on ModelWarden (${error.message}); denying at the deadline`);
    denyAt(deadline, NOT_HELD);
    return;
  }
  if (Number.isInteger(answer?.ttl_secs) && answer.ttl_secs > 0) {
    holdSecs = Math.min(holdSecs, answer.ttl_secs + 5);
    deadline = started + holdSecs * 1000;
  }
  switch (answer?.answer) {
    case "allow": {
      // R8-10: enforce local absolute deadline immediately before emitting allow.
      if (Date.now() >= deadline) {
        respond("deny", EXPIRED(holdSecs));
        return;
      }
      // R8-13: reject contradictory status, expired receipt, or mismatched identity if provided.
      if (answer.status !== undefined && answer.status !== "approved" && answer.status !== "allow") {
        denyAt(deadline, NOT_HELD);
        return;
      }
      if (Number.isSafeInteger(answer.expires_at) && answer.expires_at * 1000 <= Date.now()) {
        respond("deny", EXPIRED(holdSecs));
        return;
      }
      if (answer.session_id !== undefined && answer.session_id !== input.session_id) {
        denyAt(deadline, NOT_HELD);
        return;
      }
      if (answer.tool_name !== undefined && answer.tool_name !== input.tool_name) {
        denyAt(deadline, NOT_HELD);
        return;
      }
      respond("allow");
      return;
    }
    case "deny":
      respond(
        "deny",
        answer.status === "expired"
          ? EXPIRED(Number.isInteger(answer.ttl_secs) ? answer.ttl_secs : holdSecs)
          : `Denied by ModelWarden: ${typeof answer.reason === "string" ? answer.reason : "the approval was not granted"}`,
      );
      return;
    case "queued":
      denyAt(deadline, QUEUED);
      return;
    case "wait":
      if (answer.status === "withdrawn_by_client") {
        // The terminal answer already decided this call: nothing to answer.
        answered = true;
        const warning = takeLicenseWarning(answer?.license_warning);
        if (warning !== undefined) writeJson({ systemMessage: warning });
        return;
      }
      // No hold (the approval flow is off, dashboard login is off, a reload
      // swept it): the dialog stays open until the local deadline.
      denyAt(deadline, EXPIRED(holdSecs));
      return;
    default:
      denyAt(deadline, NOT_HELD);
  }
}

main().then(
  () => {
    if (!marked) exitWithFlush(0);
    if (answered) exitWithFlush(0);
  },
  crashed,
);
