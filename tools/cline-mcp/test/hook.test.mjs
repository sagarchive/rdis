import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { install, uninstall, status, EVENTS } from "../hooks/install.mjs";

const hook = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "hooks", "cline-hook.mjs");
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), "cm-hook-"));

function run(input, cfg) {
  const dir = tmp();
  const cfgFile = path.join(dir, "config.json");
  const log = path.join(dir, "events.jsonl");
  const seen = path.join(dir, "seen.jsonl");
  fs.writeFileSync(cfgFile, JSON.stringify({ projects: ["/work/proj"], log, seen, ...cfg }));
  return new Promise((resolve) => {
    const p = spawn("node", [hook], { env: { ...process.env, CLINE_MCP_HOOK_CONFIG: cfgFile } });
    let out = "";
    p.stdout.on("data", (d) => (out += d));
    p.on("close", (code) => resolve({ code, out, seen: fs.existsSync(seen) ? fs.readFileSync(seen, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [], log: fs.existsSync(log) ? fs.readFileSync(log, "utf8").trim().split("\n").map((l) => JSON.parse(l)) : [] }));
    p.stdin.end(typeof input === "string" ? input : JSON.stringify(input));
  });
}

test("hook logs an event for an allowlisted project and never blocks", async () => {
  const r = await run({ hookName: "PostToolUse", taskId: "t1", workspaceRoots: ["/work/proj"], postToolUse: { toolName: "run_commands", parameters: { commands: ["ls"] }, result: "SECRET-OUTPUT", success: true, executionTimeMs: 12 } }, {});
  assert.equal(r.code, 0);
  assert.equal(r.out, "{}");
  assert.equal(r.log.length, 1);
  assert.equal(r.log[0].tool.name, "run_commands");
  assert.equal(r.log[0].success, true);
  assert.ok(!JSON.stringify(r.log[0]).includes("SECRET-OUTPUT"), "tool results are not stored");
});

test("hook records nothing for a project that is not on the allowlist", async () => {
  const r = await run({ hookName: "TaskStart", taskId: "t2", workspaceRoots: ["/somewhere/else"] }, {});
  assert.equal(r.out, "{}");
  assert.equal(r.log.length, 0);
  assert.equal(r.seen.length, 1, "the event is noted as seen, with names and roots only");
  assert.deepEqual(Object.keys(r.seen[0]).sort(), ["at", "hookName", "taskId", "workspaceRoots"]);
});

test("hook survives garbage and empty input", async () => {
  for (const bad of ["{not json", "", "null"]) {
    const r = await run(bad, {});
    assert.equal(r.code, 0);
    assert.equal(r.out, "{}");
  }
});

test("hook truncates long tool input and prompts", async () => {
  const r = await run({ hookName: "UserPromptSubmit", taskId: "t3", workspaceRoots: ["/work/proj/sub"], userPromptSubmit: { prompt: "x".repeat(5000), attachments: [] } }, {});
  assert.ok(r.log[0].prompt.length <= 301);
});

test("installer writes executable shims, refuses to overwrite foreign files, and uninstalls only its own", () => {
  const dir = tmp();
  assert.deepEqual(status(dir).filter((s) => s.installed), []);
  assert.equal(install(dir).length, EVENTS.length);
  for (const e of EVENTS) assert.ok(fs.statSync(path.join(dir, e)).mode & 0o100, `${e} is executable`);
  assert.ok(fs.readFileSync(path.join(dir, "PreToolUse"), "utf8").startsWith("#!/bin/sh"));
  fs.writeFileSync(path.join(dir, "TaskStart"), "#!/bin/sh\necho mine\n");
  assert.throws(() => install(dir), /not ours/);
  const removed = uninstall(dir);
  assert.equal(removed.length, EVENTS.length - 1);
  assert.ok(fs.existsSync(path.join(dir, "TaskStart")), "a foreign hook survives uninstall");
});

test("inject delivers a pending message once, only after the named tool, and never on other events", async () => {
  const { decide } = await import("../hooks/inject.mjs");
  const file = path.join(tmp(), "inject.json");
  process.env.CLINE_MCP_INJECT_FILE = file;
  try {
    const post = (name) => ({ hookName: "PostToolUse", postToolUse: { toolName: name } });
    assert.deepEqual(decide(post("run_commands")), {}, "nothing pending");
    fs.writeFileSync(file, JSON.stringify({ text: "MESSAGE FROM CLAUDE: hello", after: "run_commands" }));
    assert.deepEqual(decide({ hookName: "PreToolUse" }), {}, "only PostToolUse delivers");
    assert.deepEqual(decide(post("cline-mcp__worker_claim")), {}, "wrong tool");
    assert.deepEqual(decide(post("run_commands")), { contextModification: "MESSAGE FROM CLAUDE: hello" });
    assert.deepEqual(decide(post("run_commands")), {}, "delivered once");
    assert.ok(fs.readdirSync(path.dirname(file)).some((f) => f.startsWith("inject.json.delivered-")), "kept as a record");
  } finally { delete process.env.CLINE_MCP_INJECT_FILE; }
});
