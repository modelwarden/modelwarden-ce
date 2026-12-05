#!/usr/bin/env node
// ModelWarden ZCode plugin: PreToolUse hook (hooks mode).
//
// Every tool call ZCode is about to run, on any provider, goes to the local
// ModelWarden proxy (POST /v1/hooks/tool-call, client "zcode") and the verdict
// comes back as ZCode's own permission result:
// - `deny`: ZCode refuses the call and shows ModelWarden's reason.
// - an unexpected confirmation decision is denied in this Free build.
// - `none`: no decision is printed, so ZCode's own permission rules decide
//   (only a due licence warning is passed to the agent as context). This
//   hook never answers "allow".
// A due licence warning is appended to a deny or ask reason, the text the
// person sees; it never changes the decision. In an Offline session the hook
// prints nothing and asks nothing.
// A Bash call that a ModelWarden route already disarmed (the proxy replaced it
// with a printf of its block reason) is denied at once with that reason,
// without asking the proxy again.
//
// ZCode lets a call run when a hook times out, crashes or prints something it
// cannot read. So every failure this script sees (unreachable proxy, timeout,
// HTTP error, unreadable verdict or input) prints an explicit deny, unless
// MODELWARDEN_FAIL_OPEN is set. The wait, counted from the start of the hook,
// is 280 s moved by however much the proxy's time for a call (T,
// `hook_budget_ms`, kept per session) exceeds 240 s, and stays 10 s below the
// `timeoutMs` in hooks.json (3600 s since 0.2.4). The request declares what is
// left of it (`client_deadline_ms`), so the proxy answers before it. Whatever
// it prints, this script exits 0, never 2.
//
// hooks.json runs it as `node "…/pre-tool-use.mjs" || exit 2`, one line that
// means the same in sh and in cmd.exe (ZCode's shell on Windows). A missing
// Node.js, or a script that cannot load or crashes, exits non-zero, and
// `exit 2` makes ZCode deny the call with the error text as the reason.
// MODELWARDEN_FAIL_OPEN does not change that: it covers only an unreachable
// or failing proxy.

import { readFileSync } from "node:fs";
import {
  CLIENT,
  CONTEXT_LATEST_REQUESTS_MARK,
  PLUGIN_VERSION,
  boundedReason,
  callIdOf,
  explainDetails,
  field,
  firstNonEmpty,
  fitContextToBody,
  hasModeLine,
  hookBudgetFile,
  isHarnessOnlyTool,
  keepHookBudgetLater,
  licenseNoticeForAgent,
  log,
  offlineGrant,
  pluginDataDir,
  preToolUseWaitMs,
  readHookBudget,
  readPrompts,
  request,
  resolveSettings,
  sessionIdOf,
  takeLicenseWarning,
  textField,
  validHookBudget,
  writeJson,
} from "./common.mjs";

function decision(kind, reason, additionalContext) {
  const output = {
    hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: kind,
      permissionDecisionReason: boundedReason(reason, 1_400),
    },
  };
  if (additionalContext !== undefined) output.hookSpecificOutput.additionalContext = boundedReason(additionalContext, 1_600);
  return output;
}

function fail(settings, why) {
  if (settings?.failOpen) {
    log(`could not check this tool call (${why}); MODELWARDEN_FAIL_OPEN is set, so it is not blocked`);
    return;
  }
  // Why an address or key was not used (an ignored ZCode config or discovery
  // file) is usually the cause, so the person sees it too.
  const notes = settings?.notes?.length ? ` Note: ${settings.notes.join("; ")}.` : "";
  writeJson(decision("deny", `ModelWarden could not check this tool call (${why}), so it is blocked (fail-closed).${notes}`));
}

/**
 * The block reason of a Bash call a ModelWarden route disarmed: the proxy
 * replaces a blocked command with `printf '%s\n' '[Tool call BLOCKED by
 * ModelWarden]: <reason>' >&2; exit 1`. Undefined for any other call.
 */
function disarmedReason(toolInput) {
  const cmd = toolInput?.command;
  if (typeof cmd !== "string") return undefined;
  const prefixEsc = "printf '%s\\n' '[Tool call BLOCKED by ModelWarden]";
  const prefixLit = "printf '%s\n' '[Tool call BLOCKED by ModelWarden]";
  const trailer = "' >&2; exit 1";
  const prefix = cmd.startsWith(prefixEsc) ? prefixEsc : cmd.startsWith(prefixLit) ? prefixLit : undefined;
  if (prefix === undefined || !cmd.endsWith(trailer)) return undefined;
  let raw = cmd.slice(prefix.length, -trailer.length).trim();
  if (raw.startsWith(":")) raw = raw.slice(1).trim();
  return raw.replaceAll("'\\''", "'").trim() || "Blocked by ModelWarden safety policy.";
}

/**
 * Judge context from the user's recent prompts in this session (stored by the
 * UserPromptSubmit hook; ZCode gives PreToolUse no conversation). Every stored
 * prompt goes whole; the proxy's judge budget decides what the Judge reads,
 * and the body limit drops the oldest first. The newest is declared the
 * latest request only when it belongs to this turn.
 */
function promptContext(settings, sessionId, turnId) {
  if (!settings.sendContext) return undefined;
  const prompts = readPrompts(pluginDataDir(process.env), sessionId);
  if (prompts.length === 0) return undefined;
  const context = { messages: prompts.map((prompt) => ({ role: "user", content: prompt.text })) };
  if (turnId !== undefined && prompts[prompts.length - 1].turn === turnId) {
    context.latest_requests = CONTEXT_LATEST_REQUESTS_MARK;
  }
  return context;
}

/** This check's verdict T ({dataDir, sessionId, budget}), kept after the answer. */
let received;

async function main() {
  const started = Date.now();
  let input;
  try {
    input = JSON.parse(readFileSync(0, "utf8"));
  } catch {
    fail(resolveSettings(process.env), "the hook input was not valid JSON");
    return;
  }
  const toolName = textField(input, "tool_name", "toolName");
  const toolInput = field(input, "tool_input", "toolInput") ?? null;

  // Offline mode for this session: act as if ModelWarden were not installed.
  // The grant is read from the proxy's signed ledger beside client.json,
  // exactly as the OpenCode and pi plugins read theirs; no request is made and
  // nothing is printed.
  const offlineSession = sessionIdOf(input);
  if (offlineSession !== undefined && offlineGrant(offlineSession) !== undefined) return;

  // A call the proxy already blocked on a route: ZCode's own denial display.
  if (toolName === "Bash" || toolName === undefined) {
    const reason = disarmedReason(toolInput);
    if (reason !== undefined) {
      writeJson(decision("deny", reason));
      return;
    }
  }

  const settings = resolveSettings(process.env);
  for (const note of settings.notes) log(note);
  const sessionId = sessionIdOf(input);
  if (toolName === undefined || sessionId === undefined) {
    fail(settings, "the hook input had no tool name or session ID");
    return;
  }
  // ZCode's own to-do list, questions and notes: never checked or blocked.
  if (isHarnessOnlyTool(toolName)) return;
  // A scheduled automation's prompt reaches ZCode's UserPromptSubmit hook as
  // if you had typed it, so it must not carry a session-mode line: only you
  // switch a session's mode.
  if ((toolName === "CronCreate" || toolName === "CronUpdate") && hasModeLine(toolInput?.prompt)) {
    writeJson(
      decision(
        "deny",
        "Blocked by ModelWarden: a scheduled automation cannot carry a ModelWarden session-mode line (`modelwarden: …`), because ZCode would run it as if the user had typed it. Only the user switches a session's mode, by typing the line in the session.",
        "ModelWarden blocked this automation because its prompt contains a ModelWarden session-mode line; do not schedule one.",
      ),
    );
    return;
  }

  const payload = {
    client: CLIENT,
    plugin_version: `${CLIENT}/${PLUGIN_VERSION}`,
    session_id: sessionId,
    tool_use_id: callIdOf(input),
    tool_name: toolName,
    tool_input: toolInput,
    cwd: textField(input, "cwd", "cwd"),
    project_dir: firstNonEmpty(process.env.ZCODE_PROJECT_DIR, process.env.CLAUDE_PROJECT_DIR) || undefined,
    context: promptContext(settings, sessionId, textField(input, "turn_id", "turnId")),
  };
  // Under the proxy's body limit: only the context shrinks, never the call.
  fitContextToBody(payload);

  const dataDir = pluginDataDir(process.env);
  const kept = readHookBudget(dataDir, sessionId);
  const deadline = started + preToolUseWaitMs(kept);
  let response;
  try {
    const timeoutMs = deadline - Date.now();
    if (timeoutMs <= 0) throw new Error("no time was left within the hook's deadline");
    payload.client_deadline_ms = Math.max(1, Math.floor(timeoutMs));
    response = await request("POST", `${settings.baseUrl}/v1/hooks/tool-call`, {
      body: payload,
      apiKey: settings.key,
      timeoutMs,
    });
  } catch (error) {
    fail(settings, `ModelWarden at ${settings.baseUrl} is unreachable: ${error.message}`);
    return;
  }
  if (response.status === 401) {
    fail(
      settings,
      `ModelWarden at ${settings.baseUrl} rejected the client key (HTTP 401); paste the proxy's client key into the modelwarden provider's API key in ZCode Settings`,
    );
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
  // The proxy's time for a call, kept for this session's next check once the
  // answer is written (below main), never before it.
  received = { dataDir, sessionId, budget: verdict?.hook_budget_ms, kept };
  const reason =
    typeof verdict?.reason === "string" && verdict.reason.trim() !== "" ? verdict.reason : "ModelWarden safety policy";
  const { link } = explainDetails(verdict?.details, settings.baseUrl);
  const linkSuffix = link ? ` (details: ${link})` : "";
  // A licence warning rides on the text the person sees (a deny or ask
  // reason); it never changes the decision. Taken only for a known decision,
  // so an unusable answer does not use up its display slot.
  const warning = ["none", "deny", "ask"].includes(verdict?.decision)
    ? takeLicenseWarning(verdict?.license_warning)
    : undefined;
  const plusWarning = (text) => (warning === undefined ? text : `${text} ${warning}`);
  const agentNotice = warning === undefined ? "" : ` ${licenseNoticeForAgent(warning)}`;
  switch (verdict?.decision) {
    case "none":
      // ZCode has no notice field for a hook: without a decision only the
      // agent can be told, and it is asked to pass the warning on.
      if (warning !== undefined) {
        writeJson({ hookSpecificOutput: { hookEventName: "PreToolUse", additionalContext: licenseNoticeForAgent(warning) } });
      }
      return;
    case "deny":
      writeJson(
        decision("deny", plusWarning(`Blocked by ModelWarden: ${reason}${linkSuffix}`), agentNotice.trim() || undefined),
      );
      return;
    case "ask": writeJson(decision("deny", plusWarning(`Blocked by ModelWarden: ${reason}${linkSuffix}`), agentNotice.trim() || undefined)); return;
    default:
      fail(settings, "ModelWarden returned an unknown decision");
  }
}

main().then(() => {
  // After the answer is written: keep the verdict's T for the session's next
  // check (best effort; an old proxy sends none and the built-in wait stays).
  // Never before the answer, so cache I/O can't delay a Deny, and never in
  // this process, so a stalled write can't hold its exit: a detached writer
  // does it, and only when T changed.
  if (received === undefined) return;
  const budget = validHookBudget(received.budget);
  const file = hookBudgetFile(received.dataDir, received.sessionId);
  if (budget !== undefined && budget !== received.kept && file) keepHookBudgetLater(file, budget);
}, (error) => {
  // Last resort: an unexpected exception must still honour the fail policy.
  let settings;
  try {
    settings = resolveSettings(process.env);
  } catch {
    settings = undefined;
  }
  fail(settings, `unexpected error: ${error?.message ?? error}`);
});
