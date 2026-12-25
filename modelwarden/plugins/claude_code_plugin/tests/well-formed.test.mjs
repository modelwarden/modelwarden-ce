// Context text the hooks send is always well-formed UTF-16 (Reviewer, 2026-10-17).
//
// The proxy's JSON parser refuses a request body with an unpaired surrogate
// escape, and the PreToolUse hook then fails closed. A first user message with
// an emoji at the per-message cap was cut inside the emoji, and that message
// is sent with every check, so every tool call of the session was blocked.
import assert from "node:assert/strict";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const { CUT_TO_FIT_NOTE, boundedReason, fitContextToBody, readTranscriptContext } = await import(
  pathToFileURL(path.join(HOOKS, "common.mjs")).href
);
// The per-message cut the plugin had before 0.3.30, kept only to place emoji where it fell.
const OLD_MESSAGE_CHARS = 32_000;

let clock = Date.parse("2026-10-17T10:00:00Z");
const at = () => new Date((clock += 1000)).toISOString();
const user = (content) => JSON.stringify({ type: "user", timestamp: at(), message: { role: "user", content } });
const assistant = (content) =>
  JSON.stringify({ type: "assistant", timestamp: at(), message: { role: "assistant", content } });

function contextOf(lines) {
  const dir = mkdtempSync(path.join(tmpdir(), "mw-wellformed-"));
  const file = path.join(dir, "5d0c6c5e-1b2f-4c55-9a55-3f1d4d7c2a10.jsonl");
  writeFileSync(file, `${lines.join("\n")}\n`);
  if (process.platform !== "win32") chmodSync(file, 0o600);
  try {
    return readTranscriptContext(file);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

const EMOJI = "\u{1F600}";

describe("well-formed context", () => {
  test("an emoji where the old per-message cap fell goes whole, and well-formed (0.3.30)", () => {
    // Since 0.3.30 no message is cut to a length of the plugin's own: an earlier
    // user message and a reply go whole, with the emoji intact.
    for (const before of [OLD_MESSAGE_CHARS - 2, OLD_MESSAGE_CHARS - 1, OLD_MESSAGE_CHARS]) {
      const owner = `${"x".repeat(before)}${EMOJI} and then the rest of the owner's words`;
      const messages = contextOf([user(owner), assistant(owner), user("go on")]);
      for (const message of messages) {
        assert.ok(message.content.isWellFormed(), `at ${before}: ${JSON.stringify(message.content.slice(-4))}`);
      }
      assert.equal(messages[0].content, owner, "an earlier user message goes whole");
      assert.equal(messages[1].content, owner, "a long reply goes whole");
      assert.equal(messages[2].content, "go on");
    }
  });

  test("a cut to fit the body limit never ends inside an emoji", () => {
    // The only cut left is the body limit's (fitContextToBody). Each size puts
    // the cut at a different place in the run of emoji.
    for (const maxBytes of [6_000, 6_001, 6_002, 6_003, 6_004, 6_005]) {
      const words = { role: "user", content: `the request ${EMOJI.repeat(4_000)}` };
      const fitted = fitContextToBody({ tool_name: "Bash", context: { messages: [words] } }, maxBytes);
      const content = fitted.context.messages[0].content;
      assert.ok(content.endsWith(CUT_TO_FIT_NOTE), `${maxBytes}`);
      assert.ok(content.isWellFormed(), `${maxBytes}: ${JSON.stringify(content.slice(-CUT_TO_FIT_NOTE.length - 4))}`);
    }
  });

  test("the user's newest words go whole and well-formed (0.3.28)", () => {
    const owner = `${"x".repeat(OLD_MESSAGE_CHARS * 3)}${EMOJI} the end \ud83d`;
    const messages = contextOf([user("start"), assistant("on it"), user(owner)]);
    const newest = messages.at(-1).content;
    assert.ok(newest.isWellFormed());
    assert.ok(newest.endsWith(`${EMOJI} the end �`), JSON.stringify(newest.slice(-12)));
    assert.equal(newest.length, owner.length);
  });

  test("a lone surrogate already in the transcript becomes U+FFFD", () => {
    const messages = contextOf([user("stop \ud83d now"), assistant("tail \udc00 end")]);
    assert.deepEqual(
      messages.map((message) => message.content),
      ["stop � now", "tail � end"],
    );
  });

  test("a permission reason cut at an emoji stays well-formed", () => {
    const reason = boundedReason(`${"r".repeat(598)}${EMOJI}${EMOJI}`);
    assert.ok(reason.isWellFormed(), JSON.stringify(reason.slice(-4)));
    assert.ok(reason.endsWith("…"));
    assert.ok(boundedReason("lone \ud83d").isWellFormed());
  });
});
