import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { env, queued, GOOD_REPORT, passA1, evidence, tmpProject, AC } from "./helpers.mjs";
import { probeCline } from "../src/probe.mjs";

const TODO = (why) => ({ todo: why });

function sessionsDir(ageMs, now) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "fm-sessions-"));
  const sid = path.join(dir, "1792000000000_abcde");
  fs.mkdirSync(sid);
  const f = path.join(sid, "1792000000000_abcde.messages.json");
  fs.writeFileSync(f, JSON.stringify({ messages: [{ role: "assistant", content: [{ type: "text", text: "working" }] }] }));
  fs.utimesSync(f, (now - ageMs) / 1000, (now - ageMs) / 1000);
  return dir;
}

async function claimAndExpire(e, leaseS = 60) {
  await queued(e, { max_attempts: 3 });
  const c = await e.call("worker_claim", { lease_s: 30 });
  e.clk.advance(31_000 + leaseS * 1000);
  e.store.reap();
  return c;
}

test("F1 report from an older epoch is rejected after a re-claim", async () => {
  const e = env();
  const first = await claimAndExpire(e);
  const second = await e.call("worker_claim", {});
  assert.ok(second.task, "task is claimable again after the lease expired");
  assert.notEqual(second.lease_token, first.lease_token);
  assert.match((await e.call("worker_report", { id: first.task.id, lease_token: first.lease_token, report: GOOD_REPORT() })).error, /stale|wrong lease/);
});

test("F1 late report from the newest epoch is accepted", TODO("late-report recovery not built"), async () => {
  const e = env();
  const c = await claimAndExpire(e);
  const r = await e.call("worker_report", { id: c.task.id, lease_token: c.lease_token, report: GOOD_REPORT() });
  assert.equal(r.accepted, true, "a valid report must not be lost because the lease lapsed while the worker was still working");
});

test("F2 a task whose worker disappears leaves executing within the bound", TODO("no authoritative worker event source yet"), async () => {
  const e = env();
  await queued(e);
  const c = await e.call("worker_claim", {});
  await e.call("worker_heartbeat", { id: c.task.id, lease_token: c.lease_token });
  assert.equal(typeof e.store.workerEvent, "function", "the server must ingest TaskCancel/TaskStart hook events");
  e.store.workerEvent({ hookName: "TaskCancel", taskId: "cline-session-1", workspaceRoots: [e.project] });
  assert.notEqual(e.store.get(c.task.id).state, "executing");
});

test("F3 probe prefers the live sessions folder over the legacy one", TODO("probe still reads only the legacy folder"), () => {
  const now = Date.now();
  const legacy = fs.mkdtempSync(path.join(os.tmpdir(), "fm-legacy-"));
  const sessions = sessionsDir(5000, now);
  const p = probeCline({ dir: legacy, sessionsDir: sessions, now });
  assert.equal(p.source, "sessions");
  assert.equal(p.state, "running");
});

test("F4 an explicit cross-project claim is flagged and audited", async () => {
  const e = env();
  const other = tmpProject("other");
  const t = (await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, project_key: other })).task;
  const c = await e.call("worker_claim", { project_key: other });
  assert.equal(c.cross_project, true);
  assert.ok(e.db.prepare("SELECT 1 FROM events WHERE kind = 'cross_project_claim' AND task_id IS ?").get(t.id) || e.db.prepare("SELECT 1 FROM events WHERE kind = 'cross_project_claim'").get());
});

test("F4 a claim for a project outside the worker's workspace roots is rejected", TODO("workspace roots are not captured"), async () => {
  const e = env();
  const mine = tmpProject("mine"), other = tmpProject("other");
  await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, project_key: other });
  const r = await e.call("worker_claim", { project_key: other, workspace_roots: [mine] });
  assert.equal(r.code, "project_outside_workspace");
});

test("F5 a worker cannot write into the master tree", TODO("no worktree quarantine"), async () => {
  const e = env();
  assert.equal(typeof e.store.createWorktree, "function", "the worker needs its own git worktree at a pinned commit");
});

test("F5 approval evidence for a different tree hash is rejected", TODO("evidence is not bound to a tree hash"), async () => {
  const e = env();
  const t = await queued(e);
  const c = await e.call("worker_claim", {});
  await e.call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT({ tree: "aaaa" }) });
  const r = await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence: [{ cmd: "t", exit_code: 0 }], tree: "bbbb" });
  assert.equal(r.code, "tree_mismatch");
});

test("F6 server-computed changed files must match the report", TODO("no attestation from git"), async () => {
  const e = env();
  assert.equal(typeof e.store.attestChangedFiles, "function", "the server must compute the changed-file set from git itself");
});

test("F7 events carry a session id", TODO("audit trail has no session identity"), async () => {
  const e = env();
  await queued(e);
  const cols = e.db.prepare("SELECT name FROM pragma_table_info('events')").all().map((c) => c.name);
  assert.ok(cols.includes("session_id"));
});

test("F7 a call without a capability token is rejected", TODO("roles are self-declared"), async () => {
  const e = env();
  const r = await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, as: "claude" });
  assert.ok(r.error, "an unauthenticated session must not be able to create or cancel tasks");
});

test("F8 preflight rejects a criterion that already passes on the baseline", TODO("acceptance commands are never run before queueing"), async () => {
  const e = env();
  const r = await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, verify_commands: [["node", "-e", "process.exit(0)"]] });
  assert.equal(r.code, "preflight_failed");
});

test("F8 preflight rejects a command that cannot run", TODO("acceptance commands are never run before queueing"), async () => {
  const e = env();
  const r = await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, verify_commands: [["node", "/nonexistent/script.mjs"]] });
  assert.ok(["preflight_failed", "forbidden_command"].includes(r.code) || r.error, "a command that errors on the baseline for the wrong reason is not a usable criterion");
  assert.equal(r.code, "preflight_failed");
});

test("F9 integration without evidence for the integrated commit is refused", TODO("integration is not recorded"), async () => {
  const e = env();
  const names = e.tools.map((t) => t.name);
  assert.ok(names.includes("record_integration"));
});

test("F11 an empty claim lists projects with pending tasks", TODO("empty claim says nothing about other projects"), async () => {
  const e = env();
  const other = tmpProject("other");
  await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, project_key: other });
  const r = await e.call("worker_claim", {});
  assert.equal(r.task, null);
  assert.ok(Array.isArray(r.projects_with_pending) && r.projects_with_pending.includes(other));
});

test("F12 a state-changing git command is refused by the hook", TODO("no hook guard"), async () => {
  const mod = await import("../src/hookguard.mjs").catch(() => null);
  assert.ok(mod, "src/hookguard.mjs must exist");
  assert.equal(mod.decide({ hookName: "PreToolUse", tool_call: { name: "run_commands", input: { commands: ["git commit -m x"] } } }).cancel, true);
});
