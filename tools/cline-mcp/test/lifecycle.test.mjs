import test from "node:test";
import assert from "node:assert/strict";
import { env, queued, runToReport, GOOD_REPORT, passA1, evidence, AC } from "./helpers.mjs";
import { STATES, nextStates, allowed, TERMINAL } from "../src/machine.mjs";

test("state machine: terminal states have no exits and nothing outside the table is allowed", () => {
  for (const s of TERMINAL) assert.deepEqual(nextStates(s), []);
  assert.equal(allowed("queued", "approved", "claude"), false);
  assert.equal(allowed("executing", "approved", "cline"), false);
  assert.equal(allowed("report_received", "approved", "cline"), false);
  assert.equal(allowed("verifying", "approved", "cline"), false);
  for (const s of STATES) for (const t of nextStates(s)) assert.ok(STATES.includes(t));
});

test("a worker can never approve its own work, by any route", async () => {
  const e = env();
  const t = await queued(e);
  await runToReport(e, t);
  assert.match((await e.call("review_decide", { id: t.id, decision: "approve", as: "cline", criteria: passA1, evidence })).error, /claude or human/);
  assert.throws(() => e.store.move(t.id, "approved", "cline"), /cannot move/);
  assert.equal(e.store.get(t.id).state, "report_received");
});

test("backlog of 12 tasks runs strictly one at a time, in priority then FIFO order, all through independent review", async () => {
  const e = env();
  const ids = [];
  for (let i = 0; i < 12; i++) ids.push((await queued(e, { title: `t${i}`, priority: i === 7 ? 5 : 0 })).id);
  const order = [];
  for (let i = 0; i < 12; i++) {
    const { claim } = await runToReport(e, e.store.get(ids[0]));
    order.push(claim.task.id);
    const busy = await e.call("worker_claim", {});
    assert.equal(busy.task, null);
    assert.ok(["awaiting_review", "worker_busy"].includes(busy.reason));
    const r = await e.call("review_decide", { id: claim.task.id, decision: "approve", criteria: passA1, evidence });
    assert.equal(r.task.state, "approved");
  }
  assert.deepEqual(order, [ids[7], ...ids.filter((x) => x !== ids[7])]);
  assert.equal((await e.call("queue_status", {})).counts.approved, 12);
});

test("cancellation at every lifecycle stage", async () => {
  const e = env();
  const draft = (await e.call("task_create", { title: "d", objective: "o" })).task;
  assert.equal((await e.call("task_cancel", { id: draft.id })).task.state, "cancelled");
  const planned = (await e.call("task_create", { title: "p", objective: "o", acceptance: AC })).task;
  await e.call("task_plan", { id: planned.id, plan: ["x"] });
  assert.equal((await e.call("task_cancel", { id: planned.id })).task.state, "cancelled");
  const q = await queued(e);
  assert.equal((await e.call("task_cancel", { id: q.id })).task.state, "cancelled");

  const a = await queued(e);
  const c = await e.call("worker_claim", {});
  assert.equal((await e.call("task_cancel", { id: a.id, reason: "no longer needed" })).task.state, "cancelled");
  assert.deepEqual(await e.call("worker_heartbeat", { id: a.id, lease_token: c.lease_token }), { cancelled: true, state: "cancelled" });
  assert.match((await e.call("worker_report", { id: a.id, lease_token: c.lease_token, report: GOOD_REPORT() })).error, /stale|not/);

  const b = await queued(e);
  const { claim } = await runToReport(e, b);
  assert.equal((await e.call("task_cancel", { id: claim.task.id })).task.state, "cancelled");
  const d = await queued(e);
  await runToReport(e, d);
  await e.store.startVerification(d.id, "claude");
  assert.equal((await e.call("task_cancel", { id: d.id })).task.state, "cancelled");
  const done = await queued(e);
  await runToReport(e, done);
  await e.call("review_decide", { id: done.id, decision: "approve", criteria: passA1, evidence });
  assert.match((await e.call("task_cancel", { id: done.id })).error, /cannot move/);
});

test("queue editing, reprioritisation, dependencies, pause and resume", async () => {
  const e = env();
  const a = await queued(e, { title: "a" });
  const b = await queued(e, { title: "b" });
  assert.equal((await e.call("task_edit", { id: b.id, priority: 9, objective: "changed" })).task.priority, 9);
  assert.match((await e.call("task_edit", { id: b.id, expect_version: 1, title: "x" })).error, /stale/);
  const dep = await queued(e, { title: "dep", depends_on: [a.id], priority: 100 });
  assert.equal((await e.call("worker_claim", {})).task.id, b.id);
  await e.call("task_cancel", { id: b.id });
  assert.equal((await e.call("worker_claim", {})).task.id, a.id, "dependent task is skipped until its dependency is approved");
  await e.call("queue_pause", { reason: "lunch" });
  await e.call("task_cancel", { id: a.id });
  assert.equal((await e.call("worker_claim", {})).reason, "paused");
  await e.call("queue_resume", {});
  assert.notEqual((await e.call("worker_claim", {})).reason, "paused");
  assert.match((await e.call("task_edit", { id: a.id, title: "no" })).error, /only draft/);
  assert.equal(e.store.get(dep.id).state, "queued");
});

test("idempotency key returns the same task", async () => {
  const e = env();
  const x = await e.call("task_create", { title: "t", objective: "o", idempotency_key: "k1" });
  const y = await e.call("task_create", { title: "t2", objective: "o2", idempotency_key: "k1" });
  assert.equal(y.duplicate, true);
  assert.equal(y.task.id, x.task.id);
});

test("audit trail is a consistent chain and the final state matches the last event", async () => {
  const e = env();
  const t = await queued(e);
  await runToReport(e, t);
  await e.call("task_verify", { id: t.id }).catch(() => {});
  await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence });
  const h = e.store.history(t.id);
  let prev = null;
  for (const ev of h.events.filter((x) => x.from_state !== x.to_state)) {
    if (prev) assert.equal(ev.from_state, prev, `event ${ev.kind} starts from ${prev}`);
    prev = ev.to_state;
  }
  assert.equal(prev, h.task.state);
  assert.equal(h.reports.length, 1);
  assert.equal(h.reviews.length, 1);
});
