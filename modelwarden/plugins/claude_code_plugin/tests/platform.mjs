// Platform facts for the hook tests, so one suite runs on Linux, macOS and
// native Windows. Imported by the *.test.mjs files; not a test itself.

import { existsSync } from "node:fs";
import path from "node:path";

export const IS_WINDOWS = process.platform === "win32";

/**
 * The POSIX shell that starts run-hook.sh. Claude Code runs hook commands
 * through Git for Windows there, so the launcher is tested with its sh.exe.
 * MODELWARDEN_TEST_SH names another one.
 */
export const POSIX_SH = IS_WINDOWS ? windowsSh() : "/bin/sh";

function windowsSh() {
  const candidates = [process.env.MODELWARDEN_TEST_SH];
  for (const root of [process.env.ProgramFiles, process.env.ProgramW6432, process.env["ProgramFiles(x86)"]]) {
    if (root) candidates.push(path.join(root, "Git", "bin", "sh.exe"), path.join(root, "Git", "usr", "bin", "sh.exe"));
  }
  return candidates.find((candidate) => candidate && existsSync(candidate)) ?? "";
}

/** The skip reason for launcher tests without a POSIX sh, else false. */
export const NO_POSIX_SH = POSIX_SH ? false : "no POSIX sh: install Git for Windows or set MODELWARDEN_TEST_SH";

/** A PATH on which no program is found. */
export const EMPTY_PATH = IS_WINDOWS ? "C:\\mw-no-such-dir" : "/nonexistent";

/**
 * The skip reason for owner and mode-bit refusals on Windows, else false.
 * readOwnedFile checks POSIX owners and modes only (common.mjs), by design.
 */
export const POSIX_ONLY = IS_WINDOWS ? "Windows has no POSIX owner or mode bits to refuse" : false;

/**
 * What a Windows child process needs besides PATH: without SystemRoot, Winsock
 * cannot start and every loopback request fails. Empty elsewhere. It never
 * carries APPDATA or USERPROFILE, so a hook cannot find this machine's own
 * client.json.
 */
export const SYSTEM_ENV = IS_WINDOWS
  ? Object.fromEntries(
      ["SystemRoot", "windir", "ComSpec", "PATHEXT", "TEMP", "TMP"]
        .filter((name) => process.env[name])
        .map((name) => [name, process.env[name]]),
    )
  : {};
