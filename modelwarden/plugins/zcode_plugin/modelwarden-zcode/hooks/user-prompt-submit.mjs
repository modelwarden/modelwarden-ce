#!/usr/bin/env node
// ModelWarden ZCode plugin: UserPromptSubmit hook (hooks mode).
//
// 1. Session modes (owner #2484): a prompt that is exactly one line
//    `modelwarden: audit|heuristics-only|offline|on [time]` (default 2 h, 1 min
//    to 24 h) switches this ZCode session. The hook posts the switch to the
//    proxy (POST /v1/hooks/session-mode, client `zcode`, origin
//    `user_prompt_submit`) and always blocks the prompt, so it never reaches
//    the model; the block reason, which ZCode shows as the turn's answer, says
//    what happened. Such a line is never kept as judge context. The switch is
//    refused, and nothing posted, when the prompt did not come from you: ZCode
//    also runs this hook inside its workflow and expert child sessions, whose
//    prompt a model or script wrote (`notYourPrompt`). A failure to reach the
//    proxy is reported, and nothing changes.
// 2. Judge context: ZCode gives a PreToolUse hook no conversation, so every
//    other prompt is kept in the plugin's own data folder (ZCODE_PLUGIN_DATA):
//    every prompt whole since 0.2.4 (no count, cut or total of the plugin's
//    own; under 8 MiB the oldest other prompts go first), one private (0600)
//    file per session, files of idle sessions removed after 7 days. The PreToolUse hook
//    sends them with each tool call. MODELWARDEN_SEND_CONTEXT=0 keeps nothing.
//
// stdout is empty or one block decision, the script exits 0, and other
// failures are only logged to stderr. hooks.json runs it as
// `node "…/user-prompt-submit.mjs" || exit 0` (the same in sh and cmd.exe).

import { readFileSync } from "node:fs";
import {
  CLIENT,
  PLUGIN_VERSION,
  SESSION_JUDGE_USAGE,
  SESSION_MODE_HTTP_TIMEOUT_MS,
  boundedReason,
  contextEnabled,
  correlationHeaders,
  describeNetworkError,
  displayBaseUrl,
  escapeRecords,
  isWakeLine,
  log,
  notYourPrompt,
  offlineGrant,
  parseDuration,
  parseJudgeDirective,
  parseModeLine,
  pluginDataDir,
  requestWithFailover,
  resolveSettings,
  sessionIdOf,
  storePrompt,
  textField,
  writeJson,
} from "./common.mjs";

const STATUS_HEALTH_TIMEOUT_MS = 2_000;

/** Stop the prompt reaching the model; ZCode shows `reason` as the answer. */
function block(reason) {
  writeJson({ decision: "block", reason: boundedReason(reason, 1_000) });
}

async function reportStatus(input) {
  const settings = resolveSettings(process.env);
  let safeBase = displayBaseUrl(settings.baseUrl);
  let reach = "does not answer";
  const sessionId = sessionIdOf(input);
  try {
    const { response: res, endpoint } = await requestWithFailover(settings, "GET", "/health", {
      sessionId,
      timeoutMs: STATUS_HEALTH_TIMEOUT_MS,
      withAuth: false,
      env: process.env,
    });
    if (endpoint?.baseUrl) safeBase = displayBaseUrl(endpoint.baseUrl);
    reach = res.status === 200 ? "answers" : `answers with HTTP ${res.status}`;
  } catch {
    // unreachable or refused destination
  }
  let sessionMode = "active (checks enabled)";
  if (sessionId !== undefined) {
    try {
      const offline = offlineGrant(sessionId, { env: process.env });
      if (offline) {
        const until = Number.isSafeInteger(offline.expiresAt)
          ? new Date(offline.expiresAt * 1000).toISOString()
          : "unknown expiry";
        sessionMode = `offline until ${until} (signed proxy grant)`;
      }
    } catch {
      // keep active fallback
    }
  }
  block(
    [
      "ModelWarden status",
      `plugin: modelwarden-zcode ${PLUGIN_VERSION}`,
      `proxy: ${reach} (${safeBase})`,
      `client key: ${settings.key ? "found" : "missing (no client key discovered)"}`,
      `if unreachable: ${settings.failOpen ? "allow (MODELWARDEN_FAIL_OPEN is set)" : "block (fail-closed)"}`,
      `session mode: ${sessionMode}`,
      "commands: /modelwarden-zcode:on | /modelwarden-zcode:audit [2h] | /modelwarden-zcode:heuristics-only [2h] | /modelwarden-zcode:offline [2h] | /modelwarden-zcode:append-extra-judge-instructions [text|+ text|show|clear] | /modelwarden-zcode:status",
      "config: local config.json · approvals: mw-proxy approvals (ModelWarden Community Edition has no web dashboard)",
    ].join("\n"),
  );
}

/** Switch this session's mode, then block the prompt with what happened. */
async function switchMode(input, line) {
  if (line.mode === "status") {
    if (line.rest.trim() !== "") {
      block("ModelWarden: status takes no arguments.");
      return;
    }
    await reportStatus(input);
    return;
  }
  if (line.mode === "judge") {
    const sessionId = sessionIdOf(input);
    const foreign = notYourPrompt(input, sessionId);
    if (foreign !== undefined) {
      block(`ModelWarden: ${foreign}, so it cannot change judge instructions. Type the line yourself in your ZCode session. Nothing changed.`);
      return;
    }
    if (sessionId === undefined) {
      block("ModelWarden: ZCode sent no session id, so judge instructions were not changed.");
      return;
    }
    const directive = parseJudgeDirective(line.rest);
    if (directive.error) {
      block(directive.error || SESSION_JUDGE_USAGE);
      return;
    }
    const judgeBody = {
      client: CLIENT,
      session_id: sessionId,
      action: directive.action,
      ...(directive.instructions !== undefined ? { instructions: directive.instructions } : {}),
      origin: "user_prompt_submit",
    };
    let settings;
    let safeBase = "the configured proxy";
    let response;
    try {
      settings = resolveSettings(process.env);
      for (const note of settings.notes) log(note);
      safeBase = displayBaseUrl(settings.baseUrl);
      ({ response } = await requestWithFailover(settings, "POST", "/v1/hooks/session-judge-instructions", {
        body: judgeBody,
        sessionId,
        timeoutMs: SESSION_MODE_HTTP_TIMEOUT_MS,
        headers: correlationHeaders(process.env),
        env: process.env,
      }));
    } catch (error) {
      block(`ModelWarden at ${safeBase} could not be reached (${describeNetworkError(error)}), so judge instructions were not changed.`);
      return;
    }
    let answer;
    try {
      answer = JSON.parse(response.body);
    } catch {
      answer = undefined;
    }
    if (response.status === 200 && answer?.ok === true) {
      block(typeof answer.message === "string" && answer.message !== "" ? answer.message : "ModelWarden: done.");
      return;
    }
    if (response.status === 401) {
      block(
        "ModelWarden rejected the client key (HTTP 401), so judge instructions were not changed; check MODELWARDEN_CLIENT_API_KEY or your modelwarden provider entry.",
      );
      return;
    }
    const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
    block(`ModelWarden did not update judge instructions: ${why}.`);
    return;
  }
  const sessionId = sessionIdOf(input);
  const foreign = notYourPrompt(input, sessionId);
  if (foreign !== undefined) {
    block(`ModelWarden: ${foreign}, so it cannot switch a session's mode. Type the line yourself in your ZCode session. Nothing changed.`);
    return;
  }
  if (sessionId === undefined) {
    block("ModelWarden: ZCode sent no session id, so the mode was not changed.");
    return;
  }
  const body = {
    client: CLIENT,
    session_id: sessionId,
    mode: line.mode,
    origin: "user_prompt_submit",
    // This plugin checks Offline grants itself (pre-tool-use.mjs).
    plugin_offline: 1,
  };
  if (line.mode !== "on") {
    const duration = parseDuration(line.rest);
    if (duration.error) {
      block(`ModelWarden: ${duration.error}. Nothing changed.`);
      return;
    }
    body.duration_secs = duration.secs;
  }
  const settings = resolveSettings(process.env);
  for (const note of settings.notes) log(note);
  const safeBase = displayBaseUrl(settings.baseUrl);
  let response;
  try {
    ({ response } = await requestWithFailover(settings, "POST", "/v1/hooks/session-mode", {
      body,
      sessionId,
      timeoutMs: SESSION_MODE_HTTP_TIMEOUT_MS,
      headers: correlationHeaders(process.env),
      env: process.env,
    }));
  } catch (error) {
    block(`ModelWarden at ${safeBase} could not be reached (${describeNetworkError(error)}), so the mode was not changed.`);
    return;
  }
  let answer;
  try {
    answer = JSON.parse(response.body);
  } catch {
    answer = undefined;
  }
  if (response.status === 200 && answer?.ok === true) {
    block(typeof answer.message === "string" && answer.message !== "" ? answer.message : "ModelWarden: done.");
    return;
  }
  const why = typeof answer?.error === "string" && answer.error !== "" ? answer.error : `HTTP ${response.status}`;
  block(`ModelWarden did not change the mode: ${why}.`);
}

function keepAsContext(input, prompt) {
  if (!contextEnabled(process.env)) return;
  const dataDir = pluginDataDir(process.env);
  const sessionId = sessionIdOf(input);
  if (!dataDir || sessionId === undefined || prompt.trim() === "") return;
  // Never store workflow/subagent prompts or automated workspace wake notices as human requests.
  if (notYourPrompt(input, sessionId) !== undefined) return;
  if (isWakeLine(prompt)) return;
  try {
    storePrompt(dataDir, sessionId, escapeRecords(prompt), textField(input, "turn_id", "turnId"));
  } catch (error) {
    log(`could not keep this prompt as judge context (${error?.code ?? error?.message ?? error})`);
  }
}

async function main() {
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    log("the prompt hook input was not valid JSON; no context kept for it");
    return;
  }
  const prompt = textField(input, "prompt", "prompt");
  if (prompt === undefined) return;
  const line = parseModeLine(prompt);
  if (line === undefined) {
    keepAsContext(input, prompt);
    return;
  }
  try {
    await switchMode(input, line);
  } catch (error) {
    // A mode line never reaches the model as a prompt, even after a failure.
    log(`session-mode switch failed: ${error?.message ?? error}`);
    block("ModelWarden: the mode switch failed, so nothing changed.");
  }
}

main().catch((error) => log(`prompt hook failed: ${error?.message ?? error}`));
