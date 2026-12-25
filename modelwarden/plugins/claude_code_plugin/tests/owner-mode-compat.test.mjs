import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, renameSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const PACKAGE = process.env.MODELWARDEN_TEST_PACKAGE_ROOT
  ? path.resolve(process.env.MODELWARDEN_TEST_PACKAGE_ROOT)
  : path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HOOKS = path.join(PACKAGE, "modelwarden-cc/hooks");
const { effectiveOfflineMode, offlineMode, sessionModeDir, setOwnerMode } = await import(pathToFileURL(path.join(HOOKS, "common.mjs")));
const { ownerModePaths, readOwnerMode, writeOwnerMode } = await import(pathToFileURL(path.join(HOOKS, "owner-mode.mjs")));
const POSIX = { skip: process.platform === "win32" ? "POSIX unsigned store is deferred on Windows" : false };
const SESSION = "k72-compat-session";
const NOW = 1_900_000_000_000;

function fixture() {
  const root = mkdtempSync(path.join(tmpdir(), "mw-k72-compat-"));
  const ledger = path.join(root, "ledger");
  mkdirSync(ledger, { mode: 0o700 });
  return { root, ledger, env: { MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") } };
}

function signed(f) {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const key = publicKey.export({ format: "der", type: "spki" }).subarray(12).toString("hex");
  const expires = NOW / 1000 + 3600;
  const grant = "k72-compat-signed";
  const bytes = `mw-session-mode-v1\nclaude-code\n${SESSION}\noffline\n${expires}\n${grant}`;
  writeFileSync(path.join(f.ledger, "session-mode-policy.json"), JSON.stringify({ public_key: key }), { mode: 0o600 });
  writeFileSync(path.join(f.ledger, "session-modes.json"), JSON.stringify({ entries: [{
    harness: "claude-code", session_id: SESSION, mode: "offline", expires_at: expires,
    grant_id: grant, signature: sign(null, Buffer.from(bytes), privateKey).toString("hex"),
  }] }), { mode: 0o600 });
}

test("un-enrolled legacy signed grants work with a normal owned 0755 ledger parent", POSIX, () => {
  const f = fixture();
  signed(f);
  chmodSync(f.ledger, 0o755);
  assert.ok(offlineMode("claude-code", SESSION, f.env, { now: NOW }));
  assert.ok(effectiveOfflineMode("claude-code", SESSION, f.env, { now: NOW }));
});

test("new private state can live below an owned non-writable-by-others 0755 ledger", POSIX, () => {
  const f = fixture();
  chmodSync(f.ledger, 0o755);
  setOwnerMode("claude-code", SESSION, "offline", 86400, f.env, { now: NOW });
  assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env, { now: NOW }).mode, "offline");
});

test("loss of a session record folder keeps its separate enrollment barrier", POSIX, () => {
  const f = fixture();
  signed(f);
  setOwnerMode("claude-code", SESSION, "on", undefined, f.env, { now: NOW });
  const paths = ownerModePaths(f.ledger, "claude-code", SESSION);
  renameSync(paths.root, path.join(f.root, "retained-record-folder"));
  assert.deepEqual(readOwnerMode(f.ledger, "claude-code", SESSION, { now: NOW }), { enrolled: true, invalid: true });
  assert.equal(effectiveOfflineMode("claude-code", SESSION, f.env, { now: NOW }), undefined);
});

test("a sub-second rollback is checked across independent clock observations", POSIX, () => {
  const f = fixture();
  writeOwnerMode(f.ledger, "claude-code", SESSION, "offline", 3600, { now: NOW + 900 });
  assert.equal(readOwnerMode(f.ledger, "claude-code", SESSION, { now: NOW + 950 }).mode, "offline");
  assert.deepEqual(readOwnerMode(f.ledger, "claude-code", SESSION, { now: NOW + 940 }), { enrolled: true, invalid: true });
});

test("relative discovery is rejected (Wave 4/5 R8-1 commit b2c3cf99/b80c76642) while absolute discovery preserves legacy signatures", POSIX, () => {
  const f = fixture();
  const previous = process.cwd();
  try {
    process.chdir(f.root);
    assert.throws(
      () => setOwnerMode("claude-code", SESSION, "offline", 3600, { MODELWARDEN_DISCOVERY_FILE: "client.json" }, { now: NOW }),
      /no absolute local ledger directory/,
    );
    const absEnv = { MODELWARDEN_DISCOVERY_FILE: path.join(f.root, "client.json") };
    setOwnerMode("claude-code", SESSION, "offline", 3600, absEnv, { now: NOW });
    assert.equal(effectiveOfflineMode("claude-code", SESSION, absEnv, { now: NOW }).mode, "offline");
  } finally { process.chdir(previous); }
});

test("H7-01: sessionModeDir rejects world-writable, /tmp, and symlinked dirs while allowing owner 0700/0755", POSIX, () => {
  const f = fixture();
  // Owner-only 0700 and 0755 directories remain accepted.
  assert.equal(sessionModeDir(f.env), f.ledger);
  chmodSync(f.ledger, 0o755);
  assert.equal(sessionModeDir(f.env), f.ledger);

  // World-writable directory (0777) is rejected.
  const worldWritable = path.join(f.root, "world-writable");
  mkdirSync(worldWritable, { mode: 0o777 });
  chmodSync(worldWritable, 0o777);
  assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(worldWritable, "client.json") }), "");

  // Shared /tmp directory is rejected.
  assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: "/tmp/client.json" }), "");

  // Symlinked directory is rejected.
  const symDir = path.join(f.root, "ledger-link");
  symlinkSync(f.ledger, symDir);
  assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(symDir, "client.json") }), "");
});
