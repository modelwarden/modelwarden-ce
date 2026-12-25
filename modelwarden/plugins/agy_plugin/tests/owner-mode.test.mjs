import assert from "node:assert/strict";
import { generateKeyPairSync, sign } from "node:crypto";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  allowOfflineNote,
  effectiveOfflineMode,
  offlineMode,
  sessionModeDir,
  setOwnerMode,
  writeOfflineNote,
} from "../modelwarden-agy/hooks/common.mjs";
import {
  acceptOwnerGrant,
  ownerModePaths,
  readOwnerMode,
  writeOwnerMode,
} from "../modelwarden-agy/hooks/owner-mode.mjs";

const SKIP_POSIX = process.platform === "win32";

test("POSIX owner-mode enrollment, expiry, clock rollback, and corrupt fail-closed", { skip: SKIP_POSIX }, () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "mw-agy-owner-"));
  try {
    chmodSync(dir, 0o700);
    const now = 1_800_000_000_000;
    const written = writeOwnerMode(dir, "antigravity", "conv-1", "offline", 600, { now });
    assert.equal(written.enrolled, true);
    assert.equal(written.mode, "offline");
    assert.equal(written.sequence, 1);

    const active = readOwnerMode(dir, "antigravity", "conv-1", { now: now + 10_000 });
    assert.equal(active.enrolled, true);
    assert.equal(active.mode, "offline");

    // Clock rollback invalidates the read rather than extending expiry.
    const rollback = readOwnerMode(dir, "antigravity", "conv-1", { now: now + 5_000 });
    assert.equal(rollback.enrolled, true);
    assert.equal(rollback.invalid, true);

    // Accepting a report-only grant updates the active record cleanly.
    assert.equal(
      acceptOwnerGrant(
        dir,
        "antigravity",
        "conv-1",
        written.commandId,
        { grantId: "g-1", expiresAt: Math.floor(now / 1000) + 600 },
        { now: now + 20_000 },
      ),
      true,
    );

    // Switching back to "on" immediately disables Offline.
    const on = writeOwnerMode(dir, "antigravity", "conv-1", "on", 0, { now: now + 30_000 });
    assert.equal(on.mode, "on");
    assert.equal(on.sequence, 2);
    const afterOn = readOwnerMode(dir, "antigravity", "conv-1", { now: now + 35_000 });
    assert.equal(afterOn.mode, "on");

    // Corrupting the enrolled record fails closed (invalid=true, never unenrolled).
    const paths = ownerModePaths(dir, "antigravity", "conv-1");
    writeFileSync(paths.record, "{corrupt", { mode: 0o600 });
    const corrupt = readOwnerMode(dir, "antigravity", "conv-1", { now: now + 40_000 });
    assert.equal(corrupt.enrolled, true);
    assert.equal(corrupt.invalid, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Signed Ed25519 offlineMode and local unreachable Offline note", { skip: SKIP_POSIX }, () => {
  const dir = mkdtempSync(path.join(os.tmpdir(), "mw-agy-signed-"));
  try {
    chmodSync(dir, 0o700);
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const spki = publicKey.export({ format: "der", type: "spki" });
    const pubHex = spki.subarray(spki.length - 32).toString("hex");
    const now = 1_800_000_000_000;
    const expiresAt = Math.floor(now / 1000) + 300;
    const grantId = "grant-abc";
    const msg = `mw-session-mode-v1\nantigravity\nconv-signed\noffline\n${expiresAt}\n${grantId}`;
    const sigHex = sign(null, Buffer.from(msg, "utf8"), privateKey).toString("hex");

    const discovery = path.join(dir, "client.json");
    const instance = { pid: process.pid, started_at: "2026-11-29T22:00:00Z" };
    writeFileSync(
      path.join(dir, "session-mode-policy.json"),
      JSON.stringify({
        version: 1,
        signed: true,
        public_key: pubHex,
        offline_when_unreachable: true,
        max_duration_secs: 3600,
        instance,
      }),
      { mode: 0o600 },
    );
    writeFileSync(
      path.join(dir, "session-modes.json"),
      JSON.stringify({
        entries: [
          {
            harness: "antigravity",
            session_id: "conv-signed",
            mode: "offline",
            expires_at: expiresAt,
            grant_id: grantId,
            signature: sigHex,
          },
        ],
      }),
      { mode: 0o600 },
    );
    const env = { MODELWARDEN_DISCOVERY_FILE: discovery };

    const signed = offlineMode("antigravity", "conv-signed", env, { now });
    assert.deepEqual(signed, { expiresAt, grantId });
    assert.equal(effectiveOfflineMode("antigravity", "conv-signed", env, { now })?.authority, "signed proxy grant");

    // Enrolling in v2 owner-mode "on" overrides legacy signed Offline grant!
    setOwnerMode("antigravity", "conv-signed", "on", 0, env, { now });
    assert.equal(effectiveOfflineMode("antigravity", "conv-signed", env, { now: now + 1000 }), undefined);

    // Local unreachable note for a non-enrolled session.
    mkdirSync(path.join(dir, "session-mode-local"), { recursive: true, mode: 0o700 });
    writeFileSync(discovery, JSON.stringify({ version: 1, base_url: "http://127.0.0.1:3758", ...instance }), {
      mode: 0o600,
    });
    const policy = JSON.parse(
      `{"version":1,"signed":true,"public_key":"${pubHex}","offline_when_unreachable":true,"max_duration_secs":3600,"instance":${JSON.stringify(instance)}}`,
    );
    const noteRes = writeOfflineNote("antigravity", "conv-note", policy, {
      kind: "refused",
      durationSecs: 300,
      env,
      now,
    });
    assert.equal(noteRes.written, true);
    assert.ok(allowOfflineNote("antigravity", "conv-note", env, { now: now + 1000 }));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("H7-01: sessionModeDir rejects world-writable, /tmp, and symlinked dirs while allowing owner 0700/0755", { skip: SKIP_POSIX }, () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "mw-agy-smd-"));
  try {
    chmodSync(root, 0o700);
    const ledger = path.join(root, "ledger");
    mkdirSync(ledger, { mode: 0o700 });
    assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);
    chmodSync(ledger, 0o755);
    assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(ledger, "client.json") }), ledger);

    const worldWritable = path.join(root, "world-writable");
    mkdirSync(worldWritable, { mode: 0o777 });
    chmodSync(worldWritable, 0o777);
    assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(worldWritable, "client.json") }), "");
    assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: "/tmp/client.json" }), "");

    const symDir = path.join(root, "ledger-link");
    symlinkSync(ledger, symDir);
    assert.equal(sessionModeDir({ MODELWARDEN_DISCOVERY_FILE: path.join(symDir, "client.json") }), "");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
