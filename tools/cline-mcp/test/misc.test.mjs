import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { env, queued, runToReport } from "./helpers.mjs";
import { probeCline, clineStorageDir } from "../src/probe.mjs";
import { dispatchToCline, triggerCommand, triggerPrompt } from "../src/dispatch.mjs";
import { STATES } from "../src/machine.mjs";

function fakeCline(messages, ageMs = 1000, now = 2_000_000_000_000) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "cline-"));
  const t = path.join(dir, "1700000000000");
  fs.mkdirSync(t);
  const f = path.join(t, "ui_messages.json");
  fs.writeFileSync(f, JSON.stringify(messages));
  fs.utimesSync(f, (now - ageMs) / 1000, (now - ageMs) / 1000);
  return { dir, now };
}

test("worker probe classifies Cline's real state from its task log", () => {
  const cases = [
    [[{ type: "ask", ask: "resume_task" }], 5000, "parked"],
    [[{ type: "say", say: "error", text: "Too many consecutive mistakes" }], 5000, "errored"],
    [[{ type: "ask", ask: "completion_result" }], 5000, "idle"],
    [[{ type: "say", say: "text" }], 5000, "running"],
    [[{ type: "say", say: "text" }], 900000, "stalled"],
  ];
  for (const [msgs, age, want] of cases) {
    const f = fakeCline(msgs, age);
    assert.equal(probeCline({ dir: f.dir, now: f.now }).state, want);
  }
  assert.equal(probeCline({ dir: "/nonexistent/dir" }).state, "unknown");
});

test("storage path is per-platform and overridable", () => {
  assert.match(clineStorageDir({}, "darwin"), /Library\/Application Support\/Code\/User\/globalStorage\/saoudrizwan.claude-dev\/tasks/);
  assert.match(clineStorageDir({ APPDATA: "C:\\Users\\x\\AppData\\Roaming" }, "win32"), /saoudrizwan.claude-dev/);
  assert.equal(clineStorageDir({ CLINE_STORAGE_DIR: "/x" }, "linux"), "/x");
});

test("dispatch builds the right OS command, names the project, and never claims execution", async () => {
  assert.equal(triggerCommand("u", "darwin")[0], "open");
  assert.deepEqual(triggerCommand("u", "win32"), ["cmd", ["/c", "start", "", "u"]]);
  assert.equal(triggerCommand("u", "linux")[0], "xdg-open");
  assert.match(triggerPrompt("/p/skink"), /project_key="\/p\/skink"/);
  let seen;
  const ok = await dispatchToCline("/p/x", { runner: (cmd, args, o, cb) => { seen = [cmd, args]; cb(null); }, platform: "darwin", env: {} });
  assert.equal(ok.sent, true);
  assert.match(ok.note, /does not confirm Cline started/);
  assert.match(decodeURIComponent(seen[1][0]), /\/p\/x/);
  const bad = await dispatchToCline("/p/x", { runner: (c, a, o, cb) => cb(new Error("no handler")), platform: "darwin", env: {} });
  assert.equal(bad.sent, false);
  assert.equal((await dispatchToCline("/p/x", { env: { CLINE_MCP_TRIGGER: "off" } })).sent, false);
});

const reachedAll = new Set();
for (const seed of [0x9e3779b9, 1, 2, 3, 42, 777]) test(`random walk (seed ${seed}) over the state machine: invariants hold under hostile call sequences`, async () => {
  let a = seed;
  const rnd = (n) => { a |= 0; a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * n); };
  const e = env();
  const tasks = [];
  const actors = ["claude", "cline", "human", "system"];
  const report = { summary: "s", files_changed: [], commands: [{ cmd: "t", exit_code: 0 }], tests: { passed: 1, failed: 0 }, limitations: [], blockers: [] };
  const crit = [{ id: "A1", pass: true, evidence: "e" }];
  let ok = 0, rejected = 0;
  const why = {};
  const reached = new Set();
  for (let step = 0; step < 1500; step++) {
    if (tasks.length < 8 || rnd(10) === 0) tasks.push((await queued(e, { priority: rnd(3) })).id);
    const id = tasks[rnd(tasks.length)];
    const t = e.store.get(id);
    const op = rnd(16);
    try {
      if (op === 0) e.store.move(id, STATES[rnd(STATES.length)], actors[rnd(4)]);
      else if (op <= 2) e.store.claim({ project_key: e.project });
      else if (op === 3) e.store.cancel(id, "claude");
      else if (op === 4) e.store.reap();
      else if (op === 5) e.clk.advance(rnd(12) ? 1000 : 2_000_000);
      else if (op === 6) e.store.retry(id, "claude");
      else if (op <= 8) { if (t.lease_token) e.store.heartbeat(id, t.lease_token); }
      else if (op === 9) { if (t.lease_token) e.store.report(id, t.lease_token, report); }
      else if (op === 10) e.store.startVerification(id, "claude");
      else if (op === 11) e.store.review(id, "claude", { decision: ["approve", "revise", "escalate", "reject"][rnd(4)], criteria: crit, evidence: [{ cmd: "t", exit_code: 0 }], findings: [{ text: `defect ${rnd(5)}` }] });
      else if (op === 12) e.store.edit(id, "claude", { priority: rnd(5) });
      else if (t.state === "queued") e.store.claim({ project_key: e.project });
      else if (t.state === "claimed" || t.state === "executing") { if (rnd(3)) e.store.heartbeat(id, t.lease_token); else e.store.report(id, t.lease_token, report); }
      else if (t.state === "report_received" || t.state === "verifying")
        e.store.review(id, "claude", { decision: rnd(5) ? "approve" : "revise", criteria: crit, evidence: [{ cmd: "t", exit_code: 0 }], findings: [{ text: `defect ${rnd(9)}` }] });
      else throw Object.assign(new Error("nothing to advance"), { code: "noop" });
      ok++;
    } catch (err) {
      rejected++;
      why[err.message.slice(0, 50)] = (why[err.message.slice(0, 50)] ?? 0) + 1;
      assert.ok(err.code || /not found|stale|cannot|invalid|only|needs|nothing|invariant/i.test(err.message), `unexpected failure type: ${err.message}`);
    }
    const active = e.db.prepare("SELECT COUNT(*) n FROM tasks WHERE state IN ('claimed','executing')").get().n;
    assert.ok(active <= 1, "at most one active task");
    for (const r of e.db.prepare("SELECT id, state FROM tasks").all()) { assert.ok(STATES.includes(r.state), `valid state ${r.state}`); reached.add(r.state); }
    const approved = e.db.prepare("SELECT t.id FROM tasks t WHERE state='approved' AND NOT EXISTS (SELECT 1 FROM reviews r WHERE r.task_id=t.id AND r.decision='approve')").all();
    assert.equal(approved.length, 0, "nothing is approved without an approving review");
    const noReport = e.db.prepare("SELECT t.id FROM tasks t WHERE state IN ('report_received','verifying','approved') AND NOT EXISTS (SELECT 1 FROM reports r WHERE r.task_id=t.id)").all();
    assert.equal(noReport.length, 0, "no task reaches review or approval without a worker report");
  }
  assert.ok(ok > 150, `only ${ok} calls succeeded (${rejected} rejected)`);
  for (const st of reached) reachedAll.add(st);
  for (const must of ["queued", "claimed", "cancelled"]) assert.ok(reached.has(must), `walk reached ${must}; why=${JSON.stringify(Object.entries(why).sort((a, b) => b[1] - a[1]).slice(0, 8))} events: ${JSON.stringify(e.db.prepare("SELECT kind, COUNT(*) n FROM events GROUP BY kind").all())}`);
  for (const { id } of e.db.prepare("SELECT id FROM tasks").all()) {
    let prev = null;
    for (const ev of e.store.history(id).events.filter((x) => x.from_state && x.to_state && x.from_state !== x.to_state)) {
      if (prev) assert.equal(ev.from_state, prev, `task ${id} event chain`);
      prev = ev.to_state;
    }
    assert.equal(prev ?? "queued", e.store.get(id).state === "draft" ? "queued" : e.store.get(id).state);
  }
});

test("across all seeds the walk reached every working state", () => {
  for (const must of ["queued", "claimed", "executing", "report_received", "approved", "cancelled", "revision_requested", "escalated", "failed"])
    assert.ok(reachedAll.has(must), `no seed reached ${must}`);
});

test("database triggers make the audit trail append-only and forbid deleting tasks", async () => {
  const e = env();
  const t = await queued(e);
  assert.throws(() => e.db.exec(`DELETE FROM tasks WHERE id = ${t.id}`), /never deleted/);
  assert.throws(() => e.db.exec("DELETE FROM events"), /append-only/);
  assert.throws(() => e.db.exec("UPDATE events SET kind = 'x'"), /append-only/);
  assert.throws(() => e.db.exec(`UPDATE tasks SET state = 'approved' WHERE id = ${t.id}`), /invariant: .*required/);
  assert.throws(() => e.db.exec(`UPDATE tasks SET state = 'claimed' WHERE id = ${t.id}`), /lease token/);
});

test("dispatch brings the project window forward before the task link (macOS only, switchable)", async () => {
  const { focusProject } = await import("../src/dispatch.mjs");
  const calls = [];
  const runner = (cmd, args, o, cb) => { calls.push([cmd, ...args]); cb(null); };
  await focusProject("/p/x", { platform: "darwin", env: {}, runner });
  assert.deepEqual(calls, [["open", "-a", "Visual Studio Code", "/p/x"]]);
  await focusProject("/p/x", { platform: "linux", env: {}, runner });
  await focusProject("/p/x", { platform: "darwin", env: { CLINE_MCP_FOCUS: "off" }, runner });
  assert.equal(calls.length, 1, "no focus on other platforms or when switched off");
  const order = [];
  await dispatchToCline("/p/x", { runner: (c, a, o, cb) => { order.push("uri"); cb(null); }, platform: "darwin", env: {}, focus: async () => { order.push("focus"); } });
  assert.deepEqual(order, ["focus", "uri"]);
});
