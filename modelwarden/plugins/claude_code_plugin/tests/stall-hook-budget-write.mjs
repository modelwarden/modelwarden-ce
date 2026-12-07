// Test-only preload, never shipped. A test loads it into a hook through
// NODE_OPTIONS (--import=<this file's URL>?marker=<path>). The hook's detached
// T writer gets it too: the writer's environment is empty, so the hook's spawn
// is patched to pass the preload on. In the writer, a renameSync into a
// hook-budget folder records the writer's pid, argv, execArgv and environment
// names in the marker file, then blocks the thread for good, like a stalled
// filesystem (review #21141, review #21147).
import childProcess from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";

const self = import.meta.url;
const marker = new URL(self).searchParams.get("marker");
const spawn = childProcess.spawn;
childProcess.spawn = (command, args, options) => {
  const passOn = Array.isArray(args) && args[0] === "--input-type=module";
  return spawn(command, passOn ? [`--import=${self}`, ...args] : args, options);
};
const rename = fs.renameSync;
fs.renameSync = (from, to) => {
  if (marker && String(to).includes(`${path.sep}hook-budget${path.sep}`)) {
    fs.writeFileSync(marker, JSON.stringify({
      pid: process.pid, argv: process.argv, execArgv: process.execArgv, env: Object.keys(process.env),
    }));
    // Stalled far past the row's 2 s limit, yet bounded: a writer a failed
    // or interrupted row never killed ends by itself, without writing.
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 30_000);
    process.exit(70);
  }
  return rename(from, to);
};
syncBuiltinESMExports();
