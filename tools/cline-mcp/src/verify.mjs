import { execFile } from "node:child_process";
import path from "node:path";
import { insideRoot } from "./security.mjs";
import { TransitionError } from "./machine.mjs";

const DEFAULT_ALLOW = ["python", "python3", ".venv/bin/python", "node", "git"];
const READ_ONLY_GIT = new Set(["status", "diff", "log", "show", "rev-parse", "ls-files", "blame"]);

export function allowList(env = process.env) {
  return (env.CLINE_MCP_VERIFY_ALLOW ? env.CLINE_MCP_VERIFY_ALLOW.split(",") : DEFAULT_ALLOW).map((s) => s.trim()).filter(Boolean);
}

export function checkArgv(argv, allow) {
  const [bin, ...rest] = argv;
  if (!allow.includes(bin)) throw new TransitionError(`verify command ${JSON.stringify(bin)} is not on the allowlist (${allow.join(", ")})`, "forbidden_command");
  if (bin === "git" && !READ_ONLY_GIT.has(rest[0])) throw new TransitionError(`verify may only run read-only git (${[...READ_ONLY_GIT].join(", ")})`, "forbidden_command");
  if (argv.some((a) => /[\0\n]/.test(a))) throw new TransitionError("verify arguments may not contain control characters", "forbidden_command");
}

function run(argv, cwd, timeoutMs) {
  return new Promise((resolve) => {
    const env = { PATH: process.env.PATH, HOME: process.env.HOME, LANG: process.env.LANG ?? "C.UTF-8" };
    const bin = argv[0].startsWith(".") ? path.join(cwd, argv[0]) : argv[0];
    execFile(bin, argv.slice(1), { cwd, env, timeout: timeoutMs, maxBuffer: 4 * 1024 * 1024, shell: false }, (err, stdout, stderr) => {
      const tail = `${stdout ?? ""}${stderr ?? ""}`.slice(-4000);
      if (err && err.killed) return resolve({ exit_code: null, timed_out: true, output_tail: tail });
      resolve({ exit_code: err ? (typeof err.code === "number" ? err.code : 127) : 0, timed_out: false, output_tail: tail });
    });
  });
}

export async function runVerification(store, id, { allow = allowList(), timeoutMs = 600000, runner = run } = {}) {
  const t = store.require(id);
  if (!["report_received", "verifying"].includes(t.state)) throw new TransitionError(`task #${id} is ${t.state}; verification runs after a report is received`, "invalid_transition");
  if (!t.verify_commands.length) throw new TransitionError(`task #${id} has no verify_commands`, "no_verification");
  const cwd = t.contract.root || t.project_key;
  if (!insideRoot(t.project_key, cwd)) throw new TransitionError("verification cwd is outside the project", "forbidden_command");
  for (const argv of t.verify_commands) checkArgv(argv, allow);
  const results = [];
  for (const argv of t.verify_commands) {
    const res = await runner(argv, cwd, timeoutMs);
    store.recordVerification(id, t.revision, argv, cwd, res);
    results.push({ argv, exit_code: res.exit_code, timed_out: res.timed_out, output_tail: res.output_tail.slice(-800) });
  }
  return { task: id, revision: t.revision, passed: results.every((r) => r.exit_code === 0 && !r.timed_out), results };
}
