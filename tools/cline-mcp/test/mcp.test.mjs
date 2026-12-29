import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { tmpProject, GOOD_REPORT, passA1, evidence } from "./helpers.mjs";

const server = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "server.mjs");
const tmpdb = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), "cm-mcp-")), "t.db");

function start(cwd, db) {
  const p = spawn("node", [server], { cwd, env: { ...process.env, CLINE_MCP_DB: db, CLINE_MCP_TRIGGER: "off" } });
  let buf = "", n = 0;
  const waiting = new Map();
  p.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) >= 0) { const l = buf.slice(0, i); buf = buf.slice(i + 1); const m = JSON.parse(l); waiting.get(m.id)?.(m); }
  });
  let dead = null;
  p.on("exit", (code) => { dead = code; for (const r of waiting.values()) r({ id: null, result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: `server exited ${code}`, code: "exited" }) }] } }); });
  p.stderr.on("data", (d) => process.stderr.write(d));
  const rpc = (method, params) => new Promise((res) => { if (dead !== null) return res({ id: null, result: { isError: true, content: [{ type: "text", text: JSON.stringify({ error: `server exited ${dead}` }) }] } }); const id = ++n; waiting.set(id, res); p.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n"); });
  const call = async (name, args = {}) => { const m = await rpc("tools/call", { name, arguments: args }); const b = JSON.parse(m.result.content[0].text); return m.result.isError ? { error: b.error, code: b.code } : b; };
  return { p, rpc, call, raw: (s) => p.stdin.write(s), stop: () => new Promise((r) => { p.once("exit", r); p.stdin.end(); }), kill: () => new Promise((r) => { p.once("exit", r); p.kill("SIGKILL"); }) };
}

test("protocol: initialize, tool schemas, unknown method, unknown tool, bad arguments, malformed json", async () => {
  const s = start(tmpProject(), tmpdb());
  const init = await s.rpc("initialize", { protocolVersion: "2025-03-26" });
  assert.equal(init.result.serverInfo.name, "cline-mcp");
  assert.equal(init.result.protocolVersion, "2025-03-26");
  const list = (await s.rpc("tools/list")).result.tools;
  assert.ok(list.length >= 20);
  for (const t of list) {
    assert.equal(t.inputSchema.additionalProperties, false, t.name);
    assert.equal(typeof t.annotations.readOnlyHint, "boolean", t.name);
  }
  assert.equal((await s.rpc("nope")).error.code, -32601);
  assert.equal((await s.rpc("tools/call", { name: "ghost", arguments: {} })).error.code, -32602);
  assert.match((await s.call("task_get", { id: "1" })).error, /must be integer/);
  assert.match((await s.call("task_get", { id: 1, extra: 1 })).error, /unknown argument/);
  assert.match((await s.call("task_get", {})).error, /missing required/);
  s.raw("{not json\n");
  s.raw(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  assert.equal((await s.rpc("ping")).result !== undefined, true, "server survives garbage input");
  await s.stop();
});

test("end to end over stdio, including SIGKILL of the server mid-task and recovery on restart", async () => {
  const project = tmpProject();
  const db = tmpdb();
  let s = start(project, db);
  const created = await s.call("task_create", { title: "feature", objective: "build it", acceptance: [{ id: "A1", text: "works" }], queue: true });
  const claim = await s.call("worker_claim", {});
  assert.equal(claim.task.id, created.task.id);
  await s.call("worker_heartbeat", { id: claim.task.id, lease_token: claim.lease_token });
  await s.kill();                                       // crash while executing
  s = start(project, db);
  const st = await s.call("queue_status", {});
  assert.equal(st.worker_active.id, created.task.id, "state survived the crash");
  assert.equal(st.counts.executing, 1);
  const rep = await s.call("worker_report", { id: claim.task.id, lease_token: claim.lease_token, report: GOOD_REPORT() });
  assert.equal(rep.accepted, true, "the original lease is still valid after a server restart");
  const ok = await s.call("review_decide", { id: claim.task.id, decision: "approve", criteria: passA1, evidence });
  assert.equal(ok.task.state, "approved");
  await s.stop();
});

test("two server processes in different projects share one database but never each other's work", async () => {
  const db = tmpdb();
  const a = tmpProject("a"), b = tmpProject("b");
  const sa = start(a, db), sb = start(b, db);
  const ta = await sa.call("task_create", { title: "A", objective: "o", acceptance: [{ text: "x" }], queue: true });
  assert.equal(ta.task.project_key, a);
  assert.equal((await sb.call("task_list", {})).tasks.length, 0);
  assert.equal((await sb.call("queue_status", {})).queue.length, 0);
  assert.equal((await sb.call("worker_claim", {})).task, null, "B's worker finds nothing of A's");
  const cross = await sb.call("worker_claim", { project_key: a });
  assert.equal(cross.cross_project, true, "explicit cross-project claims are flagged and audited");
  assert.ok(sb.p.pid && sa.p.pid);
  await sa.stop(); await sb.stop();
});

test("concurrent servers claiming the same queue: still exactly one active task", async () => {
  const db = tmpdb();
  const project = tmpProject();
  const servers = Array.from({ length: 4 }, () => start(project, db));
  await servers[0].call("task_create", { title: "t", objective: "o", acceptance: [{ text: "x" }], queue: true });
  await servers[0].call("task_create", { title: "t2", objective: "o", acceptance: [{ text: "x" }], queue: true });
  const results = await Promise.all(servers.map((s) => s.call("worker_claim", {})));
  assert.equal(results.filter((r) => r.task).length, 1);
  await Promise.all(servers.map((s) => s.stop()));
});
