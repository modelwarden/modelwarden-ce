#!/usr/bin/env node
// ModelWarden Antigravity plugin: PreInvocation hook for owner session modes.
//
//
// Switches this Antigravity session's ModelWarden mode (or prints status) when
// the user sends a standalone control line or slash skill on invocation 0:
//   /modelwarden-audit [duration]            (or `modelwarden: audit [duration]`)
//   /modelwarden-heuristics-only [duration]  (or `modelwarden: heuristics-only [duration]`)
//   /modelwarden-offline [duration]          (or `modelwarden: offline [duration]`)
//   /modelwarden-on                          (or `modelwarden: on`)
//   /modelwarden-status                      (or `modelwarden: status`)
// (plus the namespaced `/modelwarden-agy:<cmd>` and `/modelwarden-agy:modelwarden-<cmd>` forms).
//
// Always terminates the turn before the model runs so the command never
// reaches the model and prints the confirmation directly to the user.
// Ordinary prompts return `{}` immediately without network or disk I/O.

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  HOOK_CLIENT,
  PLUGIN_VERSION,
  correlationHeaders,
  cutText,
  displayProxyAddress,
  effectiveOfflineMode,
  isDestinationError,
  obtainClientKey,
  prepareRequest,
  recordOwnerGrant,
  request,
  resolveAttribution,
  resolveSettings,
  setOwnerMode,
  unwrapUserRequest,
  validSessionId,
  writeJson,
} from "./common.mjs";

const COMMANDS = new Set(["audit", "heuristics-only", "offline", "on", "status"]);
const SESSION_MODE_HTTP_TIMEOUT_MS = 5_000;
const STATUS_HEALTH_TIMEOUT_MS = 2_000;
export const DEFAULT_DURATION_SECS = 7_200;
const MIN_DURATION_SECS = 60;
export const MAX_DURATION_SECS = 86_400;

/**
 * Parse a duration such as `30m`, `2h` or `90 min`; empty means 2 hours.
 */
export function parseDuration(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") return { secs: DEFAULT_DURATION_SECS };
  const match = /^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours)$/i.exec(raw);
  if (!match) {
    return { error: `"${cutText(raw, 40, "")}" is not a duration; use for example 30m, 2h or 8h` };
  }
  const secs = Number(match[1]) * (match[2].toLowerCase().startsWith("h") ? 3_600 : 60);
  if (!Number.isSafeInteger(secs) || secs < MIN_DURATION_SECS || secs > MAX_DURATION_SECS) {
    return { error: "a mode lasts between 1 minute and 24 hours" };
  }
  return { secs };
}

/**
 * Parse a standalone session-mode or status command from `lastUserInput`, or
 * undefined for any ordinary prompt. Only matches an entire single-line user
 * message:
 *   modelwarden: <cmd>[ <args>]
 *   /modelwarden-<cmd>[ <args>]
 *   /modelwarden-agy:<cmd>[ <args>]
 *   /modelwarden-agy:modelwarden-<cmd>[ <args>]
 */
export function parseSessionModePrompt(rawInput) {
  if (typeof rawInput !== "string") return undefined;
  const text = unwrapUserRequest(rawInput).trim();
  if (text === "" || text.includes("\n") || text.includes("\r")) return undefined;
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
  const proxyAddr = displayProxyAddress(settings);
  let reach = "does not answer";
  try {
    const target = prepareRequest(settings, "/health");
    const res = await request("GET", target, { timeoutMs: STATUS_HEALTH_TIMEOUT_MS });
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
    "commands: /modelwarden-on | /modelwarden-audit [2h] | /modelwarden-heuristics-only [2h] | /modelwarden-offline [2h] | /modelwarden-status",
    "config: local config.json · approvals: mw-proxy approvals (ModelWarden Community Edition has no web dashboard)",
  ].join("\n");
}

function terminateWithMessage(message) {
  writeJson({
    injectSteps: [{ errorMessage: { userMessage: message } }],
    terminationBehavior: "terminate",
  });
}

async function post(settings, body, refresh) {
  const target = prepareRequest(settings, "/v1/hooks/session-mode");
  const apiKey = await obtainClientKey(settings, { refresh, target });
  return request("POST", target, {
    body,
    apiKey,
    timeoutMs: SESSION_MODE_HTTP_TIMEOUT_MS,
    headers: correlationHeaders(process.env),
  });
}

async function recordTransition(body, deadline = performance.now() + 1000) {
  const settings = resolveSettings(process.env, { control: true });
  const target = prepareRequest(settings, "/v1/hooks/session-mode");
  const apiKey = await obtainClientKey(settings, { cacheOnly: true, target });
  const remaining = Math.floor(deadline - performance.now());
  if (apiKey === null || remaining <= 0) return { recorded: false };
  const response = await request("POST", target, {
    body,
    apiKey,
    timeoutMs: remaining,
    headers: correlationHeaders(process.env),
  });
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
  return { recorded, answer };
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    writeJson({});
    return;
  }
  // Only act on the opening invocation of a turn (invocationNum === 0);
  // follow-up model turns after tool calls carry the same `lastUserInput`.
  if (input?.invocationNum !== 0) {
    writeJson({});
    return;
  }
  const parsed = parseSessionModePrompt(input?.lastUserInput);
  if (!parsed) {
    writeJson({});
    return;
  }
  const { command, args } = parsed;
  const ownSessionId = validSessionId(input?.conversationId);
  const attribution = resolveAttribution(input?.conversationId, process.env);
  if (command === "status") {
    if (args !== "") {
      terminateWithMessage("ModelWarden: status takes no arguments.");
      return;
    }
    terminateWithMessage(await buildStatusMessage(ownSessionId, process.env));
    return;
  }
  if (!attribution || !ownSessionId) {
    terminateWithMessage("ModelWarden: Antigravity sent no usable conversation ID, so the mode was not changed.");
    return;
  }
  // A subagent running under MODELWARDEN_PARENT_SESSION must never mutate the
  // parent session's local or proxy mode.
  if (attribution.agentId !== undefined) {
    terminateWithMessage("ModelWarden: a subagent cannot change the parent session's mode. Nothing changed.");
    return;
  }
  const sessionId = ownSessionId;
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
    let local;
    try {
      local = setOwnerMode(HOOK_CLIENT, sessionId, command, body.duration_secs);
    } catch {
      terminateWithMessage(
        "ModelWarden: the session-mode save could not be confirmed. Local state may have changed; check the next tool-call notice. The proxy was not contacted for this change.",
      );
      return;
    }
    const action =
      command === "offline"
        ? `Local Offline is on for this Antigravity session until ${new Date(local.expiresAt * 1000).toISOString()}. Tool calls are not checked.`
        : "Local Offline is off for this Antigravity session. ModelWarden hook requests are enabled.";
    const writer = `Writer ${local.writer.client}, session ${local.writer.session_id}, at ${new Date(local.writer.time * 1000).toISOString()}.`;
    let recorded = false;
    try {
      const deadline = performance.now() + 1000;
      recordOwnerGrant(HOOK_CLIENT, sessionId, local);
      const result = await recordTransition(body, deadline);
      recorded = result.recorded;
      if (recorded && command === "offline") {
        recordOwnerGrant(HOOK_CLIENT, sessionId, local, {
          grantId: result.answer.grant_id,
          expiresAt: result.answer.expires_at,
        });
      }
    } catch {
      // Local intent remains authoritative on every recording failure.
    }
    terminateWithMessage(
      `ModelWarden: ${action} ${writer} ${
        recorded
          ? "The proxy recorded this transition."
          : command === "on"
            ? "Proxy recording was not confirmed. A prior proxy Offline grant may still skip checks until it expires; retry `modelwarden: on` when the proxy is reachable."
            : "Proxy recording was not confirmed."
      }`,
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
    response = await post(settings, body, false);
    if (response.status === 401 && settings.keySource.kind === "helper") {
      response = await post(settings, body, true);
    }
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
