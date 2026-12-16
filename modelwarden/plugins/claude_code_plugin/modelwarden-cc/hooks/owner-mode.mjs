// Claude Code POSIX session owner intent, K-72 slice 1. No machine/_all mode.
// This unsigned store is protected from evaluated tool calls, not from every
// same-user process. Never describe it as a signed proxy grant or an OS sandbox.

import { createHash, randomBytes } from "node:crypto";
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync,
  openSync, opendirSync, readSync, renameSync, unlinkSync, writeFileSync,
} from "node:fs";
import path from "node:path";

const VERSION = 2;
const MAX_BYTES = 16_384;
export const MAX_DURATION_SECS = 31_536_000_000;
const CLIENT = "claude-code";
const RECORD_FIELDS = new Set([
  "version", "authority", "client", "session_id", "enrollment_id", "sequence",
  "mode", "created_at", "expires_at", "last_seen_at", "writer", "accepted_grants", "command_id",
]);

function identity(client, sessionId) {
  if (client !== CLIENT || typeof sessionId !== "string" || sessionId === ""
      || Buffer.byteLength(sessionId, "utf8") > 1024 || /[\p{Cc}\p{Cf}]/u.test(sessionId)) {
    throw new Error("no usable Claude Code session identity");
  }
}

export function ownerModePaths(directory, client, sessionId) {
  identity(client, sessionId);
  if (!directory || !path.isAbsolute(directory)) throw new Error("no absolute local ledger directory");
  const root = path.join(directory, "session-mode-local", "owner-v2", client);
  const enrollmentRoot = path.join(directory, "session-mode-local", "owner-v2-enrollment", client);
  const digest = createHash("sha256").update(`${client}\0${sessionId}`, "utf8").digest("hex");
  return {
    directory, root, enrollmentRoot,
    record: path.join(root, `${digest}.json`),
    enrollment: path.join(enrollmentRoot, `${digest}.enrolled`),
    lock: path.join(root, `${digest}.lock`),
  };
}

function owned(stat, directory = false) {
  return typeof process.getuid === "function" && stat.uid === process.getuid()
    && (stat.mode & 0o777) === (directory ? 0o700 : 0o600)
    && (directory ? stat.isDirectory() : stat.isFile() && stat.nlink === 1);
}

function privateDirectory(directory, create) {
  try {
    const stat = lstatSync(directory);
    if (!owned(stat, true)) throw new Error("local state directory is not private and owned");
    return;
  } catch (error) {
    if (error.code !== "ENOENT" || !create) throw error;
  }
  // Creating a missing ledger root is allowed without a running proxy. Its
  // existing parent must be owned and not writable by another user. Never
  // change permissions on an existing directory or follow a directory link.
  const parent = path.dirname(directory);
  let parentStat;
  try { parentStat = lstatSync(parent); } catch (error) {
    if (error.code !== "ENOENT") throw error;
    privateDirectory(parent, true);
    parentStat = lstatSync(parent);
  }
  if (!parentStat.isDirectory() || parentStat.isSymbolicLink()
      || parentStat.uid !== process.getuid() || (parentStat.mode & 0o022) !== 0) {
    throw new Error("local state parent is not safely owned");
  }
  try { mkdirSync(directory, { mode: 0o700 }); } catch (error) {
    if (error.code !== "EEXIST") throw error;
  }
  if (!owned(lstatSync(directory), true)) throw new Error("local state directory is unsafe");
  syncDirectory(parent);
}

function ledgerDirectory(directory, create) {
  let stat;
  try { stat = lstatSync(directory); } catch (error) {
    if (error.code !== "ENOENT" || !create) throw error;
    privateDirectory(directory, true);
    return;
  }
  // The existing ledger parent may be 0755. Its state children and every
  // record remain private; another user must not be able to replace them.
  if (!stat.isDirectory() || stat.isSymbolicLink() || stat.uid !== process.getuid()
      || (stat.mode & 0o022) !== 0) throw new Error("unsafe local ledger parent");
}

function safeParents(directory) {
  let prefix = path.parse(directory).root;
  for (const component of directory.slice(prefix.length).split(path.sep).filter(Boolean)) {
    prefix = path.join(prefix, component);
    let stat;
    try { stat = lstatSync(prefix); } catch (error) {
      if (error.code === "ENOENT") return;
      throw error;
    }
    if (!stat.isDirectory() || stat.isSymbolicLink()
        || ((stat.mode & 0o022) !== 0 && (stat.mode & 0o1000) === 0)) {
      throw new Error("local state has an unsafe directory ancestor");
    }
  }
}

function directories(paths, create) {
  safeParents(paths.directory);
  ledgerDirectory(paths.directory, create);
  for (const directory of [path.join(paths.directory, "session-mode-local"),
    path.join(paths.directory, "session-mode-local", "owner-v2"), paths.root,
    path.dirname(paths.enrollmentRoot), paths.enrollmentRoot]) {
    privateDirectory(directory, create);
  }
}

function readRaw(file, limit = MAX_BYTES) {
  let fd;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const stat = fstatSync(fd);
    if (!owned(stat) || stat.size > limit) throw new Error("local state file is unsafe");
    const bytes = Buffer.alloc(Math.min(stat.size + 1, limit + 1));
    const length = readSync(fd, bytes, 0, bytes.length, 0);
    if (length > limit || fstatSync(fd).size !== stat.size || length !== stat.size) {
      throw new Error("local state snapshot changed while reading");
    }
    return bytes.subarray(0, length).toString("utf8");
  } finally {
    if (fd !== undefined) closeSync(fd);
  }
}

function readPrivate(file) { return JSON.parse(readRaw(file)); }

function readOptional(file) {
  try { return readPrivate(file); } catch (error) {
    if (error.code === "ENOENT") return undefined;
    throw error;
  }
}

function syncDirectory(directory) {
  const fd = openSync(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}

function atomicRecord(paths, document) {
  directories(paths, false);
  // Existing records, including symlinks, must be validated before replacement.
  try { readRaw(paths.record); } catch (error) { if (error.code !== "ENOENT") throw error; }
  const temporary = `${paths.record}.${randomBytes(12).toString("hex")}.tmp`;
  let fd;
  try {
    fd = openSync(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    const bytes = JSON.stringify(document);
    if (Buffer.byteLength(bytes) > MAX_BYTES) throw new Error("local state exceeds its size bound");
    writeFileSync(fd, bytes);
    fsyncSync(fd);
    closeSync(fd);
    fd = undefined;
    directories(paths, false);
    renameSync(temporary, paths.record);
    syncDirectory(paths.root);
  } finally {
    if (fd !== undefined) closeSync(fd);
    try { unlinkSync(temporary); } catch (error) { if (error.code !== "ENOENT") throw error; }
  }
}

function locked(paths, operation) {
  // Keep lock-acquisition contention tightly bounded (100 ms), while granting
  // up to 2000 ms for durable commit fsyncs once the lock is held (Btrfs CoW).
  const lockDeadline = performance.now() + 100;
  const owner = { version: VERSION, pid: process.pid, nonce: randomBytes(16).toString("hex") };
  let fd;
  while (fd === undefined) {
    try {
      fd = openSync(paths.lock, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeFileSync(fd, JSON.stringify(owner));
    } catch (error) {
      if (fd !== undefined) {
        const own = fstatSync(fd);
        closeSync(fd);
        fd = undefined;
        const current = lstatSync(paths.lock);
        if (current.dev === own.dev && current.ino === own.ino) unlinkSync(paths.lock);
        throw error;
      }
      if (error.code !== "EEXIST" || performance.now() >= lockDeadline) throw error;
      // A private, well-formed lock is stale only when its recorded process
      // no longer exists. Active, reused-PID and unknown owners are never
      // force-unlocked. Compare identity/nonce before removing a stale entry.
      const before = lstatSync(paths.lock);
      const stale = readPrivate(paths.lock);
      if (!Number.isInteger(stale?.pid) || stale.pid <= 0 || stale.version !== VERSION
          || !/^[a-f0-9]{32}$/.test(stale.nonce)) throw new Error("unknown local state lock owner");
      let dead = false;
      try { process.kill(stale.pid, 0); } catch (failure) { dead = failure.code === "ESRCH"; }
      if (dead) {
        const current = lstatSync(paths.lock);
        if (current.dev === before.dev && current.ino === before.ino
            && readPrivate(paths.lock).nonce === stale.nonce) unlinkSync(paths.lock);
      } else {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5);
      }
    }
  }
  const stat = fstatSync(fd);
  const commitDeadline = performance.now() + 2_000;
  try {
    const result = operation(commitDeadline);
    if (performance.now() > commitDeadline) throw new Error("local state commit exceeded its acknowledgement budget");
    return result;
  } finally {
    closeSync(fd);
    // Never remove another entry that replaced this lock.
    const current = lstatSync(paths.lock);
    if (current.dev === stat.dev && current.ino === stat.ino) unlinkSync(paths.lock);
  }
}

function time(now) {
  const seconds = Math.floor(now / 1000);
  if (!Number.isSafeInteger(now) || !Number.isSafeInteger(seconds) || seconds <= 0
      || !Number.isFinite(new Date(now).getTime())) {
    throw new Error("the local clock is not representable");
  }
  return seconds;
}

function validEnrollment(document, client, sessionId) {
  return document && Object.keys(document).length === 5 && document.version === VERSION
    && document.client === client && document.session_id === sessionId
    && /^[a-f0-9]{32}$/.test(document.enrollment_id)
    && Number.isSafeInteger(document.created_at) && document.created_at > 0;
}

function validRecord(document, enrollment, client, sessionId) {
  if (!document || Array.isArray(document) || Object.keys(document).length !== RECORD_FIELDS.size
      || Object.keys(document).some((key) => !RECORD_FIELDS.has(key))) return false;
  const writer = document.writer;
  return document.version === VERSION && document.authority === "owner_command"
    && document.client === client && document.session_id === sessionId
    && document.enrollment_id === enrollment.enrollment_id
    && /^[a-f0-9]{32}$/.test(document.command_id)
    && Number.isSafeInteger(document.sequence) && document.sequence > 0
    && ["offline", "on"].includes(document.mode)
    && Number.isSafeInteger(document.created_at) && document.created_at >= enrollment.created_at
    && Number.isSafeInteger(document.last_seen_at) && document.last_seen_at >= document.created_at
    && Number.isSafeInteger(document.expires_at)
    && (document.mode === "on" ? document.expires_at === 0 : document.expires_at > document.created_at
      && document.expires_at - document.created_at <= MAX_DURATION_SECS
      && Number.isSafeInteger(document.expires_at * 1000)
      && Number.isFinite(new Date(document.expires_at * 1000).getTime()))
    && writer && Object.keys(writer).length === 3 && writer.client === client
    && writer.session_id === sessionId && writer.time === document.created_at
    && Array.isArray(document.accepted_grants) && document.accepted_grants.length <= 64
    && document.accepted_grants.every((grant) => grant && Object.keys(grant).length === 2
      && typeof grant.grant_id === "string" && grant.grant_id.length > 0 && grant.grant_id.length <= 256
      && Number.isSafeInteger(grant.expires_at) && grant.expires_at > 0);
}

function clockPath(paths, record) {
  return `${paths.record}.clock-${record.command_id}`;
}

function clockFence(paths, record) {
  const directory = clockPath(paths, record);
  privateDirectory(directory, false);
  const handle = opendirSync(directory);
  const entries = [];
  try {
    for (let count = 0; count < 64; count += 1) {
      const entry = handle.readSync();
      if (!entry) break;
      entries.push(entry.name);
    }
    if (handle.readSync()) throw new Error("too many local clock markers");
  } finally { handle.closeSync(); }
  let seen = record.last_seen_at * 1000;
  if (entries.length === 0) throw new Error("missing local clock fence");
  for (const name of entries) {
    const match = /^([1-9]\d*)\.fence$/.exec(name);
    const seconds = match ? Number(match[1]) : NaN;
    if (!Number.isSafeInteger(seconds) || seconds < record.created_at * 1000
        || readRaw(path.join(directory, name), 32) !== `${seconds}\n`) {
      throw new Error("invalid local clock fence");
    }
    seen = Math.max(seen, seconds);
  }
  return seen;
}

function appendClock(paths, record, seconds) {
  const directory = clockPath(paths, record);
  privateDirectory(directory, false);
  const marker = path.join(directory, `${seconds}.fence`);
  let fd;
  try {
    try {
      fd = openSync(marker, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      writeFileSync(fd, `${seconds}\n`);
    } catch (error) {
      if (fd !== undefined || error.code !== "EEXIST") throw error;
      if (readRaw(marker, 32) !== `${seconds}\n`) throw new Error("incomplete local clock marker");
      fd = openSync(marker, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    }
    if (!owned(fstatSync(fd))) throw new Error("unsafe local clock marker");
    fsyncSync(fd);
    syncDirectory(directory);
  } finally { if (fd !== undefined) closeSync(fd); }
  // Once our time is durable, older markers add no information. Removing
  // only strictly older private marker files cannot remove a concurrent
  // reader's higher fence. Reads/writes need no reader lock or growing log.
  const handle = opendirSync(directory);
  try {
    for (let count = 0; count < 64; count += 1) {
      const entry = handle.readSync();
      if (!entry) break;
      const match = /^([1-9]\d*)\.fence$/.exec(entry.name);
      if (match && Number(match[1]) < seconds) {
        const file = path.join(directory, entry.name);
        try {
          readRaw(file, 32);
          unlinkSync(file);
        } catch (error) { if (error.code !== "ENOENT") throw error; }
      }
    }
  } finally { handle.closeSync(); }
}

function loaded(paths, client, sessionId) {
  const enrollment = readOptional(paths.enrollment);
  const record = readOptional(paths.record);
  if (!enrollment && !record) return undefined;
  if (!validEnrollment(enrollment, client, sessionId) || !validRecord(record, enrollment, client, sessionId)) {
    throw new Error("enrolled local state is missing, corrupt or bound to another session");
  }
  return { enrollment, record };
}

/** A missing/corrupt enrolled record never falls back to a legacy grant. */
export function readOwnerMode(directory, client, sessionId, options = {}) {
  let { now = Date.now(), platform = process.platform } = options;
  if (platform === "win32" || client !== CLIENT) return { enrolled: false };
  try {
    const paths = ownerModePaths(directory, client, sessionId);
    safeParents(paths.root);
    safeParents(paths.enrollmentRoot);
    let present = false;
    for (const file of [paths.record, paths.enrollment]) {
      try { lstatSync(file); present = true; } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
    }
    if (!present) return { enrolled: false };
    directories(paths, false);
    // Readers never acquire the writer lock. The owner record is an atomic
    // snapshot; separate monotonic markers remember observed time/expiry
    // without racing an On command or overwriting a newer owner record.
    for (let attempt = 0; attempt < 2; attempt += 1) {
      // A concurrent reader can advance the fence after the first clock
      // snapshot. Explicit test clocks remain fixed to preserve rollback rows.
      if (attempt > 0 && options.now === undefined) now = Date.now();
      try {
      const state = loaded(paths, client, sessionId);
      if (!state) return { enrolled: false };
      const seconds = time(now);
      const record = state.record;
      const seen = clockFence(paths, record);
      if (now < seen) throw new Error("local clock moved backwards");
      if (record.mode === "offline" && now > seen) appendClock(paths, record, now);
      const observed = clockFence(paths, record);
      if (now < observed) throw new Error("local clock moved backwards");
      const current = loaded(paths, client, sessionId);
      if (!current || current.record.command_id !== record.command_id) continue;
      const active = record.mode === "offline" && record.expires_at > seconds && record.expires_at * 1000 > observed;
      return { enrolled: true, mode: active ? "offline" : "on", expiresAt: active ? record.expires_at : 0,
        writer: record.writer, sequence: record.sequence, commandId: record.command_id,
        acceptedGrants: record.accepted_grants };
      } catch (error) {
        if (attempt === 1) throw error;
        // One retry covers an append or atomic snapshot observed halfway
        // through publication. An invalid stable snapshot remains checked.
      }
    }
    throw new Error("local owner snapshot is changing");
  } catch {
    return { enrolled: true, invalid: true };
  }
}

/** Report-only grant IDs never create or extend local authority. An old
 * response cannot update a record written by a newer owner command. */
export function acceptOwnerGrant(directory, client, sessionId, commandId, grant, {
  now = Date.now(), platform = process.platform,
} = {}) {
  if (platform === "win32" || !grant || typeof grant.grantId !== "string"
      || grant.grantId.length === 0 || grant.grantId.length > 256
      || !Number.isSafeInteger(grant.expiresAt)) return false;
  const seconds = time(now);
  if (grant.expiresAt <= seconds) return false;
  const paths = ownerModePaths(directory, client, sessionId);
  directories(paths, false);
  return locked(paths, () => {
    const state = loaded(paths, client, sessionId);
    if (!state || state.record.command_id !== commandId) return false;
    const grants = state.record.accepted_grants.filter((entry) => entry.expires_at > seconds);
    if (!grants.some((entry) => entry.grant_id === grant.grantId)) {
      grants.push({ grant_id: grant.grantId, expires_at: grant.expiresAt });
    }
    const record = { ...state.record, accepted_grants: grants };
    if (!validRecord(record, state.enrollment, client, sessionId)) return false;
    atomicRecord(paths, record);
    return true;
  });
}

/** Called only after the prompt hook has established a typed slash command. */
export function writeOwnerMode(directory, client, sessionId, mode, durationSecs, {
  now = Date.now(), platform = process.platform, acceptedGrant,
} = {}) {
  if (platform === "win32") throw new Error("local owner intent is not supported on Windows");
  const seconds = time(now);
  if (!["offline", "on"].includes(mode)) throw new Error("unknown local mode");
  const expires = mode === "on" ? 0 : seconds + durationSecs;
  if (mode === "offline" && (!Number.isSafeInteger(durationSecs) || durationSecs < 60
      || durationSecs > MAX_DURATION_SECS
      || !Number.isSafeInteger(expires) || !Number.isSafeInteger(expires * 1000)
      || !Number.isFinite(new Date(expires * 1000).getTime()))) {
    throw new Error("duration or expiry is not representable");
  }
  const paths = ownerModePaths(directory, client, sessionId);
  directories(paths, true);
  return locked(paths, () => {
    let state;
    try { state = loaded(paths, client, sessionId); } catch {
      // A fresh typed owner command can repair a lost/corrupt record whose
      // enrollment still proves its storage identity. Automatic readers stay
      // checked. Unsafe files and mismatched enrollment are never replaced.
      const enrollment = readOptional(paths.enrollment);
      if (!validEnrollment(enrollment, client, sessionId)) throw new Error("local enrollment cannot be recovered safely");
      try { readRaw(paths.record); } catch (error) { if (error.code !== "ENOENT") throw error; }
      state = { enrollment };
    }
    if (!state) {
      const enrollment = { version: VERSION, client, session_id: sessionId,
        enrollment_id: randomBytes(16).toString("hex"), created_at: seconds };
      const fd = openSync(paths.enrollment, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
      try { writeFileSync(fd, JSON.stringify(enrollment)); fsyncSync(fd); } finally { closeSync(fd); }
      syncDirectory(paths.enrollmentRoot);
      state = { enrollment };
    }
    if (state.record && now < clockFence(paths, state.record)) throw new Error("local clock moved backwards");
    const sequence = (state.record?.sequence ?? 0) + 1;
    if (!Number.isSafeInteger(sequence)) throw new Error("local command sequence is not representable");
    const grants = (state.record?.accepted_grants ?? []).filter((grant) => grant.expires_at > seconds);
    if (acceptedGrant && !grants.some((grant) => grant.grant_id === acceptedGrant.grantId)) {
      grants.push({ grant_id: acceptedGrant.grantId, expires_at: acceptedGrant.expiresAt });
    }
    const record = { version: VERSION, authority: "owner_command", client, session_id: sessionId,
      enrollment_id: state.enrollment.enrollment_id, command_id: randomBytes(16).toString("hex"), sequence, mode, created_at: seconds,
      expires_at: expires, last_seen_at: seconds, writer: { client, session_id: sessionId, time: seconds },
      accepted_grants: grants };
    if (!validRecord(record, state.enrollment, client, sessionId)) throw new Error("local state failed validation");
    mkdirSync(clockPath(paths, record), { mode: 0o700 });
    appendClock(paths, record, now);
    atomicRecord(paths, record);
    return { enrolled: true, mode, expiresAt: expires, writer: record.writer, sequence, commandId: record.command_id };
  });
}
