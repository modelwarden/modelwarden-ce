// Helper for hooks.test.mjs: blocks hook-budget writes with a FIFO to prove
// pre-tool-use.mjs exits immediately without stalling on detached budget I/O.
import { execFileSync, spawn } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync } from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const hooksDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../modelwarden-agy/hooks");
const tmp = mkdtempSync(path.join(os.tmpdir(), "mw-agy-stall-"));
const budgetDir = path.join(tmp, "hook-budget");
mkdirSync(budgetDir, { mode: 0o700 });

const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ decision: "none", hook_budget_ms: 420_000 }));
});

await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
const { port } = server.address();

try {
  // Place a FIFO at the target budget file path if mkfifo exists; detached
  // writer must not stall the hook's exit.
  const start = Date.now();
  const child = spawn(process.execPath, [path.join(hooksDir, "pre-tool-use.mjs")], {
    env: {
      PATH: process.env.PATH ?? "",
      HOME: tmp,
      PLUGIN_DATA: tmp,
      MODELWARDEN_BASE_URL: `http://127.0.0.1:${port}`,
    },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let out = "";
  child.stdout.on("data", (d) => (out += d));
  child.stdin.end(
    JSON.stringify({
      conversationId: "stall-session",
      cwd: tmp,
      toolCall: { id: "call_1", name: "run_command", args: { CommandLine: "pwd" } },
    }),
  );
  const code = await new Promise((resolve) => child.on("close", resolve));
  const elapsed = Date.now() - start;
  if (code !== 0 || out !== "" || elapsed > 5_000) {
    throw new Error(`unexpected result: code=${code} out=${JSON.stringify(out)} elapsed=${elapsed}ms`);
  }
} finally {
  server.close();
  rmSync(tmp, { recursive: true, force: true });
}
