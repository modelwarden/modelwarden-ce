// K-72 s1: explicit private session roots, synthetic identities and no cleanup.
// These are local POSIX/unit vectors, not native Windows/second-user proof.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, copyFileSync, linkSync, mkdirSync, mkdtempSync, readFileSync,
  readdirSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test as nativeTest } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc", "hooks");
const OWNER = pathToFileURL(path.join(HOOKS, "owner-mode.mjs")).href;
const { acceptOwnerGrant, ownerModePaths, readOwnerMode, writeOwnerMode } = await import(OWNER);
const { effectiveOfflineMode, offlineNotice } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")));
const { parseDuration, typedExpansion } = await import(pathToFileURL(path.join(HOOKS, "prompt-expansion.mjs")));
const CLIENT = "claude-code";
const SESSION = "k72-private-session-one";
const NOW = 1_900_000_000_000;
const test = (name, run) => nativeTest(name, {
  skip: process.platform === "win32" ? "POSIX local owner intent is deferred on Windows" : false,
}, run);

function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "mw-k72-owner-"));
  chmodSync(root, 0o700);
  const ledger = path.join(root, "ledger");
  return { root, ledger, env: { MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") } };
}

function privateFile(file, content) {
  writeFileSync(file, typeof content === "string" ? content : JSON.stringify(content), { mode: 0o600 });
  chmodSync(file, 0o600);
}

function write(f, mode = "offline", seconds = 43200, now = NOW, session = SESSION) {
  return writeOwnerMode(f.ledger, CLIENT, session, mode, seconds, { now });
}

function read(f, now = NOW, session = SESSION) {
  return readOwnerMode(f.ledger, CLIENT, session, { now });
}

test("owner duration grammar enforces [60s, 31536000000s] cap and rejects overflow", () => {
  for (const [input, secs] of [["", 7200], ["24h", 86400], ["24 hours", 86400],
    ["25h", 90000], ["48h", 172800], ["1441m", 86460], ["7d", 604800], ["2 weeks", 1209600],
    ["1y", 31536000], ["1000y", 31536000000], ["forever", 31536000000], ["indefinite", 31536000000],
    ["2 min", 120], ["3 MINS", 180], ["2 hrs", 7200], ["1 minute", 60]]) {
    assert.deepEqual(parseDuration(input), { secs });
  }
  for (const input of ["0h", "-1h", "1.5h", "1e3h", "Infinityh", "1h trailing", "1001y", "99999999h"]) {
    assert.equal(typeof parseDuration(input).error, "string", input);
  }
  const f = fixture();
  assert.throws(() => writeOwnerMode(f.ledger, CLIENT, SESSION, "offline", 31_536_000_001, { now: NOW }));
  assert.throws(() => writeOwnerMode(f.ledger, CLIENT, SESSION, "offline", 59, { now: NOW }));
  assert.equal(writeOwnerMode(f.ledger, CLIENT, SESSION, "offline", 7 * 86_400, { now: NOW }).expiresAt, NOW / 1000 + 7 * 86_400);
  assert.equal(read(f).mode, "offline");
  write(f, "on");
  assert.equal(typedExpansion({ expansion_type: "slash_command" }), true);
  for (const expansion_type of [undefined, "mcp_prompt", "api", "rpc", "workflow", "subagent", "replay"]) {
    assert.equal(typedExpansion({ expansion_type, command_source: "plugin" }), false);
  }
});

test("local Offline persists without a proxy, policy, discovery or key", () => {
  const f = fixture();
  const mode = write(f);
  assert.equal(mode.expiresAt, NOW / 1000 + 43200);
  assert.equal(read(f).mode, "offline");
  assert.equal(read(f).writer.client, CLIENT);
  assert.equal(read(f).writer.session_id, SESSION);
  assert.equal(read(f).writer.time, NOW / 1000);
  const effective = effectiveOfflineMode(CLIENT, SESSION, f.env, { now: NOW });
  assert.equal(effective.expiresAt, mode.expiresAt);
  const notice = offlineNotice(effective, SESSION);
  for (const text of ["not checked", "unsigned", "recorded writer", CLIENT, SESSION, "2030-03-"]) {
    assert.ok(notice.includes(text), text);
  }
});

test("session/client binding does not adopt another session's complete record", () => {
  const f = fixture();
  const first = write(f);
  const source = ownerModePaths(f.ledger, CLIENT, SESSION);
  const secondId = "k72-private-session-two";
  write(f, "on", undefined, NOW, secondId);
  const second = ownerModePaths(f.ledger, CLIENT, secondId);
  copyFileSync(source.enrollment, second.enrollment);
  copyFileSync(source.record, second.record);
  const clock = `${second.record}.clock-${first.commandId}`;
  mkdirSync(clock, { mode: 0o700 });
  for (const name of readdirSync(`${source.record}.clock-${first.commandId}`)) {
    copyFileSync(path.join(`${source.record}.clock-${first.commandId}`, name), path.join(clock, name));
    chmodSync(path.join(clock, name), 0o600);
  }
  assert.deepEqual(read(f, NOW, secondId), { enrolled: true, invalid: true });
  assert.equal(readOwnerMode(f.ledger, "codex", SESSION, { now: NOW }).enrolled, false);
});

test("a structurally valid unchecked forgery within 1000y remains an explicit unsigned residual; over max is rejected", () => {
  const f = fixture();
  write(f);
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  const record = JSON.parse(readFileSync(paths.record));
  record.expires_at += 3600;
  privateFile(paths.record, record);
  const forged = effectiveOfflineMode(CLIENT, SESSION, f.env, { now: NOW });
  assert.equal(forged.expiresAt, record.expires_at);
  assert.ok(offlineNotice(forged, SESSION).includes("unsigned"));
  assert.ok(offlineNotice(forged, SESSION).includes(`recorded writer ${CLIENT}, session ${SESSION}`));
  // Exceeding MAX_DURATION_SECS (31_536_000_000s) is rejected fail-closed.
  record.expires_at = record.created_at + 31_536_000_001;
  privateFile(paths.record, record);
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
  delete record.writer;
  privateFile(paths.record, record);
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
});

test("on is a durable local tombstone and stale responses cannot overwrite it", () => {
  const f = fixture();
  const first = write(f);
  const grant = { grantId: "fixture-old-grant", expiresAt: NOW / 1000 + 3600 };
  assert.equal(acceptOwnerGrant(f.ledger, CLIENT, SESSION, first.commandId, grant, { now: NOW }), true);
  const on = write(f, "on", undefined, NOW + 1000);
  assert.equal(read(f, NOW + 1000).mode, "on");
  assert.equal(read(f, NOW + 1000).acceptedGrants[0].grant_id, grant.grantId);
  assert.equal(acceptOwnerGrant(f.ledger, CLIENT, SESSION, first.commandId,
    { grantId: "fixture-late-grant", expiresAt: grant.expiresAt }, { now: NOW + 1000 }), false);
  assert.equal(read(f, NOW + 1000).commandId, on.commandId);
  const fresh = write(f, "offline", 86400, NOW + 2000);
  assert.ok(fresh.sequence > on.sequence);
  assert.equal(read(f, NOW + 2000).mode, "offline");
});

test("expiry and clock rollback stay checked in a separate short-lived process", () => {
  const f = fixture();
  write(f, "offline", 60);
  assert.equal(read(f, NOW + 61000).mode, "on");
  const script = `import {readOwnerMode} from ${JSON.stringify(OWNER)};
    console.log(JSON.stringify(readOwnerMode(${JSON.stringify(f.ledger)}, ${JSON.stringify(CLIENT)},
      ${JSON.stringify(SESSION)}, {now:${NOW + 30000}})));`;
  const child = spawnSync(process.execPath, ["--input-type=module", "-e", script], {
    encoding: "utf8", env: { PATH: process.env.PATH, HOME: f.root }, timeout: 2000,
  });
  assert.equal(child.status, 0, child.stderr);
  assert.deepEqual(JSON.parse(child.stdout), { enrolled: true, invalid: true });
  assert.equal(read(f, NOW + 62000).mode, "on");
});

test("a concurrent reader refreshes its clock on retry without extending expiry", () => {
  const f = fixture();
  const local = write(f, "offline", 600);
  assert.equal(read(f, NOW + 10).mode, "offline");
  const realNow = Date.now;
  let calls = 0;
  let result;
  try {
    Date.now = () => calls++ === 0 ? NOW : NOW + 10;
    result = readOwnerMode(f.ledger, CLIENT, SESSION);
  } finally { Date.now = realNow; }
  assert.equal(result.mode, "offline");
  assert.equal(result.expiresAt, local.expiresAt);
  assert.equal(read(f, NOW).invalid, true, "an explicit rollback still stays checked");
});

test("clock markers remain bounded while preserving every observed high-water time", () => {
  const f = fixture();
  const local = write(f);
  for (let second = 1; second <= 128; second += 1) assert.equal(read(f, NOW + second * 1000).mode, "offline");
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  assert.equal(readdirSync(`${paths.record}.clock-${local.commandId}`).length, 1);
  assert.deepEqual(read(f, NOW + 127000), { enrolled: true, invalid: true });
});

test("missing/corrupt enrolled records fail checked until fresh owner intent", () => {
  const f = fixture();
  write(f);
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  privateFile(paths.record, "{");
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
  write(f, "on");
  assert.equal(read(f).mode, "on");
  unlinkSync(paths.record);
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
  write(f);
  assert.equal(read(f).mode, "offline");
});

test("unsafe files, hardlinks and symlinked ancestors never grant Offline", () => {
  const f = fixture();
  write(f);
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  chmodSync(paths.record, 0o644);
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
  chmodSync(paths.record, 0o600);
  linkSync(paths.record, path.join(f.root, "record-link"));
  assert.deepEqual(read(f), { enrolled: true, invalid: true });
  const other = fixture();
  mkdirSync(other.ledger, { mode: 0o700 });
  const link = path.join(f.root, "ledger-link");
  symlinkSync(other.ledger, link);
  assert.throws(() => writeOwnerMode(path.join(link, "nested"), CLIENT, SESSION, "offline", 60, { now: NOW }));
});

test("readers do not take a writer lock; active/unknown lock owners are not evicted", () => {
  const f = fixture();
  write(f);
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  privateFile(paths.lock, { version: 2, pid: process.pid, nonce: "a".repeat(32) });
  assert.equal(read(f).mode, "offline");
  const start = performance.now();
  assert.throws(() => write(f, "on"));
  assert.ok(performance.now() - start < 300, "writer did not honor its bounded wait");
  assert.equal(JSON.parse(readFileSync(paths.lock)).pid, process.pid);
  privateFile(paths.lock, { version: 99, pid: process.pid, nonce: "a".repeat(32) });
  assert.throws(() => write(f, "on"));
  assert.equal(JSON.parse(readFileSync(paths.lock)).version, 99);
});

test("dead lock owners can be retired and the command remains atomic", () => {
  const f = fixture();
  write(f);
  const paths = ownerModePaths(f.ledger, CLIENT, SESSION);
  const dead = spawnSync(process.execPath, ["-e", ""], { env: { PATH: process.env.PATH, HOME: f.root } });
  assert.equal(dead.status, 0);
  privateFile(paths.lock, { version: 2, pid: dead.pid, nonce: "b".repeat(32) });
  write(f, "on");
  assert.equal(read(f).mode, "on");
});

nativeTest("overflow and Windows unsigned mode are errors before any state write", () => {
  const f = fixture();
  assert.throws(() => write(f, "offline", Number.MAX_SAFE_INTEGER));
  assert.deepEqual(readdirSync(f.root), []);
  for (const mode of ["on", "offline"]) {
    assert.throws(() => writeOwnerMode(f.ledger, CLIENT, SESSION, mode, 60, { now: Number.MAX_SAFE_INTEGER }));
  }
  assert.deepEqual(readdirSync(f.root), []);
  assert.throws(() => writeOwnerMode(f.ledger, CLIENT, SESSION, "offline", 60, { platform: "win32", now: NOW }));
  assert.deepEqual(readdirSync(f.root), []);
  assert.deepEqual(readOwnerMode(f.ledger, CLIENT, SESSION, { platform: "win32", now: NOW }), { enrolled: false });
});
