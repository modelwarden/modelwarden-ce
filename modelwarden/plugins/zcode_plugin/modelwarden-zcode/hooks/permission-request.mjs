#!/usr/bin/env node
// ModelWarden ZCode plugin: PermissionRequest hook (hooks mode).
//
// ZCode runs this hook while its approval card is open. For a call
// ModelWarden asked about, the hook lists the same call on the ModelWarden
// Approvals page (POST /v1/hooks/permission-hold, naming the call's id) and
// waits; ZCode takes the first answer, the person's or this hook's.
// - An operator's approval on the Approvals page answers the card `allow`,
//   for that one call (the proxy answers `allow` only then, and only with
//   dashboard login enabled).
// - An operator's denial, or the hold expiring unanswered, answers `deny`.
// - Anything else prints nothing, so the card keeps waiting for the person:
//   a card ModelWarden did not ask for (the proxy answers `wait` at once), no
//   hold (approvals or dashboard login off), a queued hold, an unreachable
//   proxy, a timeout or an error.
// Only identifiers and the tool input go to the proxy; never the prompts.
// hooks.json runs it as `node "…/permission-request.mjs" || exit 0` (the same
// in sh and cmd.exe): without Node.js the card is left to the person. The
// script itself always exits 0.
// Timers nest: the proxy's hold (<= 540 s) ends 5 s before HOLD_REMAINING_MS,
// the HTTP wait ends HOLD_HTTP_GRACE_MS after it, all below the 600 s
// `timeoutMs` in hooks.json.

import { readFileSync } from "node:fs";
import {
  CLIENT,
  HOLD_HTTP_GRACE_MS,
  HOLD_REMAINING_MS,
  boundedReason,
  callIdOf,
  correlationHeaders,
  field,
  log,
  requestWithFailover,
  resolveSettings,
  sessionIdOf,
  takeLicenseWarning,
  textField,
  trustedForAllow,
  writeJson,
} from "./common.mjs";

function respond(behavior, message) {
  writeJson({
    hookSpecificOutput: {
      hookEventName: "PermissionRequest",
      decision: behavior === "allow" ? { behavior: "allow" } : { behavior: "deny", message: boundedReason(message, 1_400) },
    },
  });
}

function minutes(seconds) {
  if (!Number.isInteger(seconds) || seconds <= 0) return "the hold time";
  return seconds < 120 ? `${seconds} seconds` : `${Math.round(seconds / 60)} minutes`;
}

async function main() {
  const input = JSON.parse(readFileSync(0, "utf8"));
  const sessionId = sessionIdOf(input);
  const toolName = textField(input, "tool_name", "toolName");
  if (sessionId === undefined || toolName === undefined) return;
  const settings = resolveSettings(process.env);
  if (!settings.endpoints.some((ep) => trustedForAllow(ep.baseUrl))) {
    // Plain HTTP to another machine could be rewritten into an `allow`: no
    // hold, the card alone decides.
    log("ModelWarden is reached over plain HTTP on another host; no Approvals hold for this card");
    return;
  }
  // Never later than the hook's own budget, whatever happens below.
  const holdDeadline = Date.now() + HOLD_REMAINING_MS;
  setTimeout(() => process.exit(0), HOLD_REMAINING_MS + HOLD_HTTP_GRACE_MS + 5_000).unref();
  let answer;
  try {
    const { response } = await requestWithFailover(settings, "POST", "/v1/hooks/permission-hold", {
      buildBody: (reqTimeoutMs) => {
        const fromReq = Number.isFinite(reqTimeoutMs)
          ? Math.floor(reqTimeoutMs - HOLD_HTTP_GRACE_MS)
          : HOLD_REMAINING_MS;
        const fromClock = Math.floor(holdDeadline - Date.now());
        const remainingMs = Math.max(0, Math.min(HOLD_REMAINING_MS, fromReq, fromClock));
        if (remainingMs < 1_000) {
          throw new Error("no time was left within the hold's deadline");
        }
        return {
          client: CLIENT,
          session_id: sessionId,
          tool_use_id: callIdOf(input),
          tool_name: toolName,
          tool_input: field(input, "tool_input", "toolInput") ?? null,
          remaining_ms: remainingMs,
        };
      },
      sessionId,
      deadline: holdDeadline + HOLD_HTTP_GRACE_MS,
      timeoutMs: HOLD_REMAINING_MS + HOLD_HTTP_GRACE_MS,
      headers: correlationHeaders(process.env),
      filterEndpoint: (ep) => trustedForAllow(ep.baseUrl),
      env: process.env,
    });
    if (response.status !== 200) throw new Error(`HTTP ${response.status}`);
    answer = JSON.parse(response.body);
  } catch (error) {
    log(`could not hold this card on ModelWarden (${error.message}); the card decides`);
    return;
  }
  switch (answer?.answer) {
    case "allow":
      respond("allow");
      return;
    case "deny": {
      const message =
        answer.status === "expired"
          ? `Not answered on the ModelWarden Approvals page within ${minutes(answer.ttl_secs)}; denied. This call cannot be approved later; do not retry unless the user asks.`
          : `Denied by ModelWarden: ${typeof answer.reason === "string" ? answer.reason : "the approval was not granted"}`;
      // A licence warning rides on the deny message, which the person sees.
      // An allow has no message field, and nothing is printed without an
      // answer, so the warning is not taken there.
      const warning = takeLicenseWarning(answer.license_warning);
      respond("deny", warning === undefined ? message : `${message} ${warning}`);
      return;
    }
    default:
      // wait, queued or anything new: the person answers the card.
      return;
  }
}

// A failure prints nothing: the person answers the card.
main().catch((error) => log(`permission hook failed: ${error?.message ?? error}`));
