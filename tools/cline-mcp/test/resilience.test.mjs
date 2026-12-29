import test from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { env, queued, runToReport, GOOD_REPORT, passA1, evidence, tmpProject, clock, AC } from "./helpers.mjs";
import { openDb, SCHEMA_VERSION, currentVersion } from "../src/db.mjs";
import { Store } from "../src/store.mjs";

const pexec = promisify(execFile);
const child = path.join(path.dirname(new URL(import.meta.url).pathname), "claim-child.mjs");
const tmpdb = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), "cm-db-")), "t.db");

test("concurrent claims from separate processes: exactly one wins, the single-worker invariant holds", async () => {
  const file = tmpdb();
  const project = tmpProject();
  const e = env({ file, project });
  for (let i = 0; i < 3; i++) await queued(e, { title: `t${i}` });
  const outs = await Promise.all(Array.from({ length: 8 }, () => pexec("node", [child, file, project]).then((r) => JSON.parse(r.stdout))));
  const winners = outs.filter((o) => o.id !== null);
  assert.equal(winners.length, 1, JSON.stringify(outs));
  assert.equal(outs.filter((o) => o.error).length, 0, JSON.stringify(outs));
  assert.equal(e.db.prepare("SELECT COUNT(*) n FROM tasks WHERE state IN ('claimed','executing')").get().n, 1);
});

test("two projects share one worker: the busy worker is reported, never double-booked", async () => {
  const file = tmpdb();
  const a = tmpProject("a"), b = tmpProject("b");
  const ea = env({ file, project: a }), eb = env({ file, project: b });
  await queued(ea);
  await queued(eb);
  const ca = await ea.call("worker_claim", {});
  assert.ok(ca.task);
  const cb = await eb.call("worker_claim", {});
  assert.equal(cb.task, null);
  assert.equal(cb.reason, "worker_busy");
  assert.equal(cb.active_project, "other");
});

test("project isolation: a claim for project A can never return project B's task", async () => {
  const file = tmpdb();
  const a = tmpProject("a"), b = tmpProject("b");
  const ea = env({ file, project: a }), eb = env({ file, project: b });
  const tb = await queued(eb, { title: "B only" });
  assert.equal((await ea.call("worker_claim", {})).task, null);
  assert.equal((await ea.call("task_list", {})).tasks.length, 0);
  assert.equal((await ea.call("task_get", { id: tb.id })).task.project_key, b, "ids are global but every listing and claim is scoped");
  const own = await queued(ea, { title: "A" });
  assert.equal((await ea.call("worker_claim", {})).task.id, own.id);
  await ea.call("queue_pause", {});
  assert.equal(eb.store.isPaused(b), false, "pausing A does not pause B");
});

test("process restart at every state: state survives reopening the database between every step", async () => {
  const file = tmpdb();
  const project = tmpProject();
  const fresh = () => env({ file, project });
  const t = await queued(fresh());
  const c = await fresh().call("worker_claim", {});
  assert.equal(fresh().store.get(t.id).state, "claimed");
  await fresh().call("worker_heartbeat", { id: t.id, lease_token: c.lease_token });
  assert.equal(fresh().store.get(t.id).state, "executing");
  await fresh().call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT() });
  assert.equal(fresh().store.get(t.id).state, "report_received");
  await fresh().store.startVerification(t.id, "claude");
  assert.equal(fresh().store.get(t.id).state, "verifying");
  const r = await fresh().call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence });
  assert.equal(r.task.state, "approved");
  assert.equal(fresh().store.history(t.id).events.length, 8);
});

test("a killed process mid-lease leaves a recoverable task, never a false success", async () => {
  const file = tmpdb();
  const project = tmpProject();
  const clk = clock();
  const e = env({ file, project, clk });
  const t = await queued(e, { max_attempts: 2 });
  const c = await e.call("worker_claim", { lease_s: 60 });
  e.db.close();                                               // process dies without a report
  const e2 = env({ file, project, clk });
  assert.equal(e2.store.get(t.id).state, "claimed");
  clk.advance(61_000);
  assert.deepEqual(e2.store.reap(), [{ id: t.id, to: "queued" }]);
  const c2 = await e2.call("worker_claim", {});
  assert.equal(c2.task.attempts, 2);
  assert.match((await e2.call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT() })).error, /stale/, "old lease cannot report");
  clk.advance(61_000 * 20);
  assert.deepEqual(e2.store.reap(), [{ id: t.id, to: "failed" }], "retry budget exhausted: failed, not approved");
});

test("fault injection: a failure inside a transaction rolls everything back", async () => {
  const e = env();
  const t = await queued(e);
  const real = e.store.event.bind(e.store);
  e.store.event = () => { throw new Error("disk full"); };
  assert.throws(() => e.store.claim({ project_key: e.project }), /disk full/);
  e.store.event = real;
  assert.equal(e.store.get(t.id).state, "queued");
  assert.equal(e.store.get(t.id).attempts, 0);
  assert.ok((await e.call("worker_claim", {})).task);
});

test("migrations: v1 database upgrades in place; newer schema is refused; a failing migration rolls back", () => {
  const file = tmpdb();
  const db = openDb(file);
  assert.equal(currentVersion(db), SCHEMA_VERSION);
  db.exec("UPDATE meta SET value = '99' WHERE key = 'schema_version'");
  db.close();
  assert.throws(() => openDb(file), /newer than this server/);

  const f2 = tmpdb();
  const raw = openDb(f2);
  raw.exec("DROP TABLE verifications; ALTER TABLE tasks DROP COLUMN finding_hash; ALTER TABLE tasks DROP COLUMN dispatched_at; UPDATE meta SET value='1' WHERE key='schema_version'");
  raw.exec("CREATE TABLE verifications (blocker TEXT)");
  raw.close();
  assert.throws(() => openDb(f2), /migration 2 failed and was rolled back/);
  const check = new (await_import()).DatabaseSync(f2);
  assert.equal(check.prepare("SELECT value FROM meta WHERE key='schema_version'").get().value, "1");
  assert.equal(check.prepare("SELECT COUNT(*) n FROM pragma_table_info('tasks') WHERE name='finding_hash'").get().n, 0);
});
function await_import() { return globalThis.__sqlite ??= (process.getBuiltinModule ? process.getBuiltinModule("node:sqlite") : null); }

test("busy database: a lock held by another process makes a claim wait, not fail or corrupt", async () => {
  const file = tmpdb();
  const e = env({ file });
  await queued(e);
  const holder = spawn("node", ["-e", `
    const { DatabaseSync } = require("node:sqlite");
    const db = new DatabaseSync(process.argv[1]);
    db.exec("BEGIN IMMEDIATE"); console.log("locked");
    setTimeout(() => { db.exec("COMMIT"); process.exit(0); }, 400);`, file]);
  await new Promise((res) => holder.stdout.once("data", res));
  const t0 = Date.now();
  const out = e.store.claim({ project_key: e.project });
  assert.ok(out.task, "claim succeeded after the lock was released");
  assert.ok(Date.now() - t0 >= 300, "it waited for the lock");
});

test("archive hides terminal tasks but never deletes rows", async () => {
  const e = env();
  const t = await queued(e);
  await e.call("task_cancel", { id: t.id });
  e.clk.advance(40 * 86400000);
  const before = e.db.prepare("SELECT COUNT(*) n FROM tasks").get().n;
  assert.equal((await e.call("archive", { older_than_days: 30 })).archived, 1);
  assert.equal(e.db.prepare("SELECT COUNT(*) n FROM tasks").get().n, before);
  assert.equal((await e.call("task_list", {})).tasks.length, 0);
  assert.equal(e.store.history(t.id).events.length >= 3, true);
});
