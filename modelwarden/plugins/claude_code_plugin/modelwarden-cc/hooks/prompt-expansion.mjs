// ModelWarden Claude Code plugin: UserPromptExpansion hook for the owner's
// session modes (plan session-modes.md rev 4).
//
//
// The plugin's `audit`, `heuristics-only`, `offline` and `on` commands switch
// this session: Audit (ModelWarden records but blocks nothing, its global
// audit-only for this session), Heuristics only (hard rules still block, the
// judge is off; owner 2026-10-19), Offline (the plugin skips ModelWarden
// entirely) or back on.
// Claude Code fires this event only for a command the user typed; the
// commands carry `disable-model-invocation`, and the built-in
// session_mode_command rule blocks a tool call that types one into a pane.
// The hook reports the switch to the local proxy and always blocks the
// expansion, so the command never reaches Claude; the block reason tells the
// user what happened.

import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  PLUGIN_VERSION,
  correlationHeaders,
  cutText,
  displayProxyAddress,
  effectiveOfflineMode,
  isCodexHook,
  obtainClientKey,
  prepareRequest,
  isDestinationError,
  request,
  recordOwnerGrant,
  resolveSettings,
  setOwnerMode,
  writeJson,
} from "./common.mjs";

const COMMANDS = new Set(["audit", "heuristics-only", "offline", "on", "status"]);
const PLUGIN_NAMESPACE = "modelwarden-cc";
const SESSION_MODE_HTTP_TIMEOUT_MS = 5_000;
const STATUS_HEALTH_TIMEOUT_MS = 2_000;
export const DEFAULT_DURATION_SECS = 7_200;
const MIN_DURATION_SECS = 60;
export const MAX_DURATION_SECS = 31_536_000_000;
const UNIT_SECS = { m: 60, h: 3_600, d: 86_400, w: 604_800, y: 31_536_000 };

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
    return `ModelWarden status\nplugin: modelwarden-cc ${PLUGIN_VERSION}\nproxy: configuration error (${cutText(error?.message ?? "unknown", 120)})`;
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
      const offline = effectiveOfflineMode("claude-code", sessionId, env);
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
    `plugin: modelwarden-cc ${PLUGIN_VERSION}`,
    `proxy: ${reach} (${proxyAddr}, via ${settings.addressSource})`,
    `client key: ${describeKeySource(settings.keySource)}`,
    `if unreachable: ${settings.failOpen ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block (fail-closed)"}`,
    `session mode: ${sessionMode}`,
    "commands: /modelwarden-cc:on | /modelwarden-cc:audit [2h] | /modelwarden-cc:heuristics-only [2h] | /modelwarden-cc:offline [2h] | /modelwarden-cc:status",
    "config: local config.json · approvals: mw-proxy approvals (ModelWarden Community Edition has no web dashboard)",
  ].join("\n");
}

/**
 * A duration such as `30m`, `8h`, `7d`, `1y` or `forever`; none means 2 hours. Returns
 * `{ secs }` or `{ error }`.
 */
export function parseDuration(text) {
  const raw = typeof text === "string" ? text.trim() : "";
  if (raw === "") return { secs: DEFAULT_DURATION_SECS };
  if (/^(forever|indefinite|indefinitely|permanent|unlimited)$/i.test(raw)) {
    return { secs: MAX_DURATION_SECS };
  }
  const match =
    /^(\d+)\s*(m|min|mins|minute|minutes|h|hr|hrs|hour|hours|d|day|days|w|wk|wks|week|weeks|y|yr|yrs|year|years)$/i.exec(
      raw,
    );
  if (!match) {
    return { error: `"${cutText(raw, 40, "")}" is not a duration; use for example 30m, 8h, 7d or forever` };
  }
  const secs = Number(match[1]) * UNIT_SECS[match[2][0].toLowerCase()];
  if (!Number.isSafeInteger(secs) || secs > MAX_DURATION_SECS) {
    return { error: "duration is too large; use up to 1000y or forever" };
  }
  if (secs < MIN_DURATION_SECS) {
    return { error: "a mode must last at least 1 minute" };
  }
  return { secs };
}

/**
 * Parse the plugin's session-mode command and remaining arguments from a
 * UserPromptExpansion hook payload, or undefined for unrelated commands.
 * Supports:
 * - `/modelwarden-cc:<cmd> [args]` (and bare `<cmd>` when `command_source === "plugin"`)
 * - `/modelwarden-cc:modelwarden <cmd> [args]` or `/modelwarden <cmd> [args]`
 * - Raw prompt fallback `/modelwarden <cmd> [args]` or `/modelwarden-<cmd> [args]`
 */
export function parseSessionModeInvocation(input) {
  const name = typeof input?.command_name === "string" ? input.command_name.trim() : "";
  const rawArgs = typeof input?.command_args === "string" ? input.command_args : "";
  if (name !== "") {
    const colon = name.lastIndexOf(":");
    const ns = colon >= 0 ? name.slice(0, colon) : "";
    const leaf = colon >= 0 ? name.slice(colon + 1) : name;
    if (colon >= 0 && ns !== PLUGIN_NAMESPACE) return undefined;
    if (leaf === "modelwarden") {
      if (colon < 0 && input?.command_source !== undefined && input.command_source !== "plugin") {
        return undefined;
      }
      const m = /^\s*(audit|heuristics[-_]only|offline|on|status)(?:\s+([\s\S]*))?$/i.exec(rawArgs);
      if (!m) return undefined;
      return { command: m[1].toLowerCase().replace("_", "-"), args: (m[2] ?? "").trim() };
    }
    const stripped = leaf.startsWith("modelwarden-") ? leaf.slice("modelwarden-".length) : leaf;
    if (!COMMANDS.has(stripped)) return undefined;
    if (colon < 0 && input?.command_source !== "plugin") return undefined;
    return { command: stripped, args: rawArgs };
  }
  if (typeof input?.prompt === "string") {
    const line = input.prompt.trim();
    if (line !== "" && !line.includes("\n") && !line.includes("\r")) {
      const m = /^\/modelwarden(?:\s+|-)(audit|heuristics[-_]only|offline|on|status)(?:\s+(.*))?$/i.exec(line);
      if (m) {
        return { command: m[1].toLowerCase().replace("_", "-"), args: (m[2] ?? "").trim() };
      }
    }
  }
  return undefined;
}

/**
 * The plugin's own command this expansion is for, or undefined. The
 * namespaced form must be this plugin's; the bare form counts only when
 * Claude Code says a plugin supplied it.
 */
export function sessionModeCommand(input) {
  return parseSessionModeInvocation(input)?.command;
}

/**
 * True only for a slash command the user typed. The hook input's
 * `expansion_type` is the field that separates the kinds: a typed slash
 * command is "slash_command", a tool/model-invoked MCP prompt is
 * "mcp_prompt". The optional `command_source` names where the command was
 * defined (for example "plugin"), not who invoked it, so it cannot make this
 * decision.
 */
export function typedExpansion(input) {
  return input?.expansion_type === "slash_command";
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
  const response = await request("POST", target,
    { body, apiKey, timeoutMs: remaining, headers: correlationHeaders(process.env) });
  let answer;
  try { answer = JSON.parse(response.body); } catch { /* no matching receipt */ }
  const recorded = response.status === 200 && answer?.ok === true
    && (body.mode === "on" ? typeof answer.ended === "boolean"
      : answer.mode === "offline" && Number.isSafeInteger(answer.started_at)
        && Number.isSafeInteger(answer.expires_at)
        && answer.expires_at - answer.started_at === body.duration_secs
        && typeof answer.grant_id === "string" && answer.grant_id.length > 0);
  return { recorded, answer };
}

function block(reason) {
  writeJson({ decision: "block", reason });
}

async function main() {
  if (isCodexHook(process.env)) return;
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    return;
  }
  const invocation = parseSessionModeInvocation(input);
  if (invocation === undefined) return; // not this plugin's command: let it expand
  const { command, args: commandArgs } = invocation;
  // This gate owns every local mutation AND every session-mode POST, including
  // the reachable-proxy path. Plugin provenance alone is not person intent.
  if (!typedExpansion(input)) {
    block("ModelWarden: only a typed slash command changes a session mode. Nothing changed.");
    return;
  }
  const sessionId = typeof input.session_id === "string" ? input.session_id : "";
  if (command === "status") {
    if (typeof commandArgs === "string" && commandArgs.trim() !== "") {
      block("ModelWarden: status takes no arguments.");
      return;
    }
    block(await buildStatusMessage(sessionId || undefined, process.env));
    return;
  }
  if (sessionId === "") {
    block("ModelWarden: Claude Code sent no session id, so the mode was not changed.");
    return;
  }
  if (command === "on" && typeof commandArgs === "string" && commandArgs.trim() !== "") {
    block("ModelWarden: on takes no arguments. Nothing changed.");
    return;
  }
  const body = {
    client: "claude-code",
    session_id: sessionId,
    // The proxy's mode id is snake_case (`heuristics_only`).
    mode: command.replace("-", "_"),
    origin: "user_prompt_expansion",
  };
  if (command !== "on") {
    const duration = parseDuration(commandArgs);
    if (duration.error) {
      block(`ModelWarden: ${duration.error}. Nothing changed.`);
      return;
    }
    body.duration_secs = duration.secs;
  }
  if ((command === "offline" || command === "on") && process.platform !== "win32") {
    let local;
    try {
      // Intent is durable before discovery, policy/PID checks or network work.
      local = setOwnerMode("claude-code", sessionId, command, body.duration_secs);
    } catch {
      block("ModelWarden: the session-mode save could not be confirmed. Local state may have changed; check the next tool-call notice. The proxy was not contacted for this change.");
      return;
    }
    const action = command === "offline"
      ? `Local Offline is on for this Claude Code session until ${new Date(local.expiresAt * 1000).toISOString()}. Tool calls are not checked.`
      : "Local Offline is off for this Claude Code session. ModelWarden hook requests are enabled.";
    const writer = `Writer ${local.writer.client}, session ${local.writer.session_id}, at ${new Date(local.writer.time * 1000).toISOString()}.`;
    let recorded = false;
    try {
      const deadline = performance.now() + 1000;
      recordOwnerGrant("claude-code", sessionId, local);
      const result = await recordTransition(body, deadline);
      recorded = result.recorded;
      if (recorded && command === "offline") {
        recordOwnerGrant("claude-code", sessionId, local,
          { grantId: result.answer.grant_id, expiresAt: result.answer.expires_at });
      }
    } catch { /* local intent remains authoritative on every recording failure */ }
    block(`ModelWarden: ${action} ${writer} ${recorded ? "The proxy recorded this transition." : command === "on" ? "Proxy recording was not confirmed. A prior proxy Offline grant may still skip checks until it expires; retry /modelwarden-cc:on when the proxy is reachable." : "Proxy recording was not confirmed."}`);
    return;
  }
  if (command === "offline" || command === "on") {
    // Windows keeps its signed-only authority, with the same no-fallback,
    // one-attempt/cache-only control transport. No unsigned record is written.
    try {
      const result = await recordTransition(body);
      block(result.recorded
        ? (result.answer.message || "ModelWarden: the proxy recorded this session transition.")
        : "ModelWarden: proxy recording was not confirmed. Windows uses signed grants; an existing signed Offline mode may still apply.");
    } catch {
      block("ModelWarden: proxy recording was not confirmed. Windows uses signed grants; an existing signed Offline mode may still apply.");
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
    block(
      `${isDestinationError(error) ? error.message : `ModelWarden at ${displayProxyAddress(settings)} could not be reached (${error.message})`}, so the mode was not changed. Any local Offline mode is unchanged and may still be active; use /modelwarden-cc:on to enable hook requests.`,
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
      try { setOwnerMode("claude-code", sessionId, "on"); } catch {
        block("ModelWarden: the proxy recorded the mode, but local Offline could not be cleared safely. An existing local Offline mode may still apply.");
        return;
      }
    }
    block(typeof answer.message === "string" && answer.message !== "" ? answer.message : "ModelWarden: done.");
    return;
  }
  const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
  block(`ModelWarden did not change the mode: ${why}.`);
}

// Run only as the hook script; tests import the helpers above.
if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => {
    // A failure here must never let the command reach Claude as a prompt:
    // block it with a short note.
    block("ModelWarden: the mode switch failed, so nothing changed.");
  });
}
