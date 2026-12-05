// The user's newest words reach ModelWarden whole (plugin 0.3.28). Before
// 0.3.28 every message was clipped to 2,000 characters before the proxy saw it,
// so a long last prompt lost its end whatever the judge budget. Since 0.3.30
// every message of the read tail goes whole: the plugin keeps no per-message
// cut, message count or total of its own, and the proxy's judge budget decides
// what the judge reads. Only the hook request stays under HOOK_BODY_MAX_BYTES,
// where the newest words are the last to go.
import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");

// The caps the plugin had before 0.3.30, kept here only to prove they are gone.
const OLD_MESSAGE_CHARS = 32_000;
const OLD_TOTAL_CHARS = 1_280_000;

const {
  CUT_TO_FIT_NOTE,
  SUBAGENT_TASK_LABEL,
  TRANSCRIPT_TAIL_BYTES,
  fitContextToBody,
  readTranscriptContext,
  subagentTranscriptPath,
} = await import(pathToFileURL(path.join(HOOKS, "common.mjs")).href);

let clock = Date.parse("2026-11-22T10:00:00Z");
const at = () => new Date((clock += 1000)).toISOString();
const user = (content) => JSON.stringify({ type: "user", timestamp: at(), message: { role: "user", content } });
const assistant = (text) =>
  JSON.stringify({ type: "assistant", timestamp: at(), message: { role: "assistant", content: [{ type: "text", text }] } });
const AGENT = "a1b2c3d4e5f6";

function workspace() {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-last-prompt-"));
  const file = path.join(dir, "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10.jsonl");
  return {
    file,
    write(lines, target = file) {
      mkdirSync(path.dirname(target), { recursive: true });
      writeFileSync(target, `${lines.join("\n")}\n`);
    },
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  };
}

const longPrompt = (marker) => `Publish the notes. ${"Keep every section as written. ".repeat(4_000)}${marker}`;

describe("the user's newest words go whole (0.3.28)", () => {
  test("a long last prompt is sent whole, its end included, after heavy replies", () => {
    const ws = workspace();
    const prompt = longPrompt("LAST-PROMPT-END");
    ws.write([user(prompt), ...Array.from({ length: 30 }, (_, n) => assistant(`step ${n} ${"o".repeat(40_000)}`))]);
    const messages = readTranscriptContext(ws.file);
    ws.cleanup();
    assert.ok(prompt.length > 100_000);
    assert.equal(messages[0].content, prompt);
    // The replies are whole too (0.3.30): each is longer than the old 32,000 cut.
    assert.equal(messages.length, 31);
    messages.slice(1).forEach((message, n) => assert.equal(message.content, `step ${n} ${"o".repeat(40_000)}`));
  });

  test("an older long request goes whole as well, not only the newest words (0.3.30)", () => {
    const ws = workspace();
    const older = longPrompt("OLDER-END");
    const newest = longPrompt("NEWEST-END");
    ws.write([user(older), assistant("on it"), user(newest)]);
    const messages = readTranscriptContext(ws.file);
    ws.cleanup();
    assert.ok(older.length > OLD_MESSAGE_CHARS);
    assert.equal(messages[0].content, older, "the older request keeps its end");
    assert.equal(messages.at(-1).content, newest);
  });

  test("no total of the plugin's own: every reply of the read tail goes, past the old 1.28 M (0.3.30)", () => {
    const ws = workspace();
    const prompt = longPrompt("KEPT-END");
    const replies = Array.from({ length: 60 }, (_, n) => assistant(`reply ${n} ${"r".repeat(OLD_MESSAGE_CHARS)}`));
    ws.write([user(prompt), ...replies]);
    const messages = readTranscriptContext(ws.file);
    ws.cleanup();
    assert.equal(messages[0].content, prompt, "the newest words are never left out");
    const others = messages.slice(1);
    const total = others.reduce((sum, message) => sum + message.content.length, 0) + prompt.length;
    assert.ok(total > OLD_TOTAL_CHARS, `${total}: the old total no longer applies`);
    assert.deepEqual(others.map((message) => message.content), Array.from({ length: 60 }, (_, n) => `reply ${n} ${"r".repeat(OLD_MESSAGE_CHARS)}`));
  });

  test("a long subagent run: its first task is read from the start and sent whole", () => {
    const ws = workspace();
    const side = subagentTranscriptPath(ws.file, AGENT);
    const task = longPrompt("TASK-END");
    ws.write([user("Run the release checks."), assistant("Delegating.")]);
    const steps = Array.from({ length: 160 }, (_, n) => assistant(`sub step ${n} ${"s".repeat(30_000)}`));
    ws.write([user(task), ...steps], side);
    const messages = readTranscriptContext(ws.file, { agentId: AGENT });
    ws.cleanup();
    assert.ok(160 * 30_000 > TRANSCRIPT_TAIL_BYTES, "the task lies before the tail");
    assert.equal(messages[0].content, "Run the release checks.");
    const sent = messages.find((message) => message.content.startsWith(SUBAGENT_TASK_LABEL));
    assert.ok(sent, "the task is sent");
    assert.equal(sent.role, "assistant");
    assert.equal(sent.content, `${SUBAGENT_TASK_LABEL}${task}`);
    assert.ok(messages.at(-1).content.startsWith("[subagent] sub step 159 "));
  });

  test("a wake line or a typed-but-unshown message is not the newest words", () => {
    // With no per-message cut left, being the newest words matters only under
    // the body limit: those are the last to go (fitContextToBody).
    const wake = "[Workspace Notice] New for user: latest in project/example/judge from teammate. Read them with workspace_messages forMe=true.";
    const prompt = `ship it ${"w".repeat(2_000)}`;
    const typed = `[typed, not yet shown to the agent] ${"p".repeat(2_000)}`;
    const context = { messages: [
      { role: "user", content: prompt },
      { role: "user", content: wake },
      { role: "user", content: typed },
    ] };
    const whole = fitContextToBody({ tool_name: "Bash", context }, 1_000_000);
    assert.deepEqual(whole.context.messages.map((message) => message.content), [prompt, wake, typed], "under the limit all go whole");
    const fitted = fitContextToBody({ tool_name: "Bash", context }, 2_200);
    assert.deepEqual(fitted.context.messages.map((message) => message.content), [prompt],
      "the wake line and the typed message go before the newest words");
  });
});

describe("the hook request stays under the body limit (0.3.28)", () => {
  const payload = (messages) => ({
    client: "claude-code",
    session_id: "s",
    tool_name: "Bash",
    tool_input: { command: "./publish.sh" },
    context: { messages, records: "escaped-v2", latest_requests: "1" },
  });
  const bytes = (value) => Buffer.byteLength(JSON.stringify(value), "utf8");

  test("a request under the limit is unchanged", () => {
    const small = payload([{ role: "user", content: "go" }]);
    assert.equal(fitContextToBody(small, 4_096), small);
  });

  test("older messages go first, the newest words stay whole", () => {
    const messages = [
      ...Array.from({ length: 10 }, (_, n) => ({ role: "assistant", content: `old ${n} ${"a".repeat(500)}` })),
      { role: "user", content: `the request ${"q".repeat(1_000)}` },
    ];
    const fitted = fitContextToBody(payload(messages), 3_000);
    assert.ok(bytes(fitted) <= 3_000, `${bytes(fitted)}`);
    assert.equal(fitted.context.messages.at(-1).content, messages.at(-1).content);
    assert.ok(fitted.context.messages.length < messages.length);
    assert.deepEqual(fitted.tool_input, { command: "./publish.sh" }, "the call is never changed");
  });

  test("then the newest words are cut with a note, and with no room the context is left out", () => {
    const words = { role: "user", content: `the request ${"q".repeat(20_000)}` };
    const fitted = fitContextToBody(payload([words]), 6_000);
    assert.ok(bytes(fitted) <= 6_000, `${bytes(fitted)}`);
    assert.ok(fitted.context.messages[0].content.endsWith(CUT_TO_FIT_NOTE));
    assert.ok(fitted.context.messages[0].content.startsWith("the request "));

    const huge = { ...payload([words]), tool_input: { content: "c".repeat(10_000) } };
    const without = fitContextToBody(huge, 6_000);
    assert.equal(without.context, undefined);
    assert.equal(without.tool_input.content.length, 10_000, "the call is never changed");
  });
});
