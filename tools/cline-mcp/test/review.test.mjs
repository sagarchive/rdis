import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { env, queued, runToReport, GOOD_REPORT, passA1, evidence, tmpProject } from "./helpers.mjs";

test("missing, malformed, duplicate and stale reports never complete a task", async () => {
  const e = env();
  const t = await queued(e);
  const c = await e.call("worker_claim", {});
  assert.match((await e.call("worker_report", { id: t.id, lease_token: c.lease_token })).error, /missing required/);
  const bad = await e.call("worker_report", { id: t.id, lease_token: c.lease_token, report: { summary: "done" } });
  assert.equal(bad.accepted, false);
  assert.ok(bad.errors.length >= 3);
  assert.equal(e.store.get(t.id).state, "claimed", "malformed report leaves the task unfinished");
  const lying = await e.call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT({ tests: { passed: 0, failed: 2 } }) });
  assert.match(lying.errors.join(), /tests failed but no limitation/);
  assert.match((await e.call("worker_report", { id: t.id, lease_token: "deadbeef", report: GOOD_REPORT() })).error, /stale|wrong lease/);
  assert.equal((await e.call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT() })).accepted, true);
  assert.match((await e.call("worker_report", { id: t.id, lease_token: c.lease_token, report: GOOD_REPORT() })).error, /stale|wrong lease/, "duplicate delivery rejected");
  assert.equal(e.store.reports(t.id).length, 1);
  assert.equal(e.store.get(t.id).state, "report_received", "a report is not approval");
});

test("approval needs evidence for every mandatory criterion; a worker's success claim is not enough", async () => {
  const e = env();
  const t = await queued(e, { acceptance: [{ id: "A1", text: "one" }, { id: "A2", text: "two" }, { id: "A3", text: "nice", mandatory: false }] });
  await runToReport(e, t);
  const noEv = await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1 });
  assert.match(noEv.error, /mandatory criteria not shown/);
  assert.match((await e.call("review_decide", { id: t.id, decision: "approve", criteria: [...passA1, { id: "A2", pass: true, evidence: "x" }] })).error, /independent evidence/);
  assert.match((await e.call("review_decide", { id: t.id, decision: "approve", criteria: [...passA1, { id: "A2", pass: false, evidence: "x" }], evidence })).error, /A2/);
  assert.match((await e.call("review_decide", { id: t.id, decision: "approve", criteria: [...passA1, { id: "A2", pass: true, evidence: "x" }], evidence: [{ cmd: "t", exit_code: 1 }] })).error, /non-zero exit/);
  const ok = await e.call("review_decide", { id: t.id, decision: "approve", criteria: [...passA1, { id: "A2", pass: true, evidence: "x" }], evidence });
  assert.equal(ok.task.state, "approved");
  assert.ok(e.store.history(t.id).events.some((x) => x.kind === "review_refused"), "refused approvals are audited");
});

test("independent verification catches a deliberately failing implementation that claims success", async () => {
  const project = tmpProject();
  fs.writeFileSync(path.join(project, "check.mjs"), "process.exit(Number(process.env.NEVER) || 3)\n");
  const e = env({ project });
  const t = await queued(e, { verify_commands: [["node", "check.mjs"]] });
  await runToReport(e, t, GOOD_REPORT({ summary: "all tests pass, ship it" }));
  const v = await e.call("task_verify", { id: t.id });
  assert.equal(v.passed, false);
  assert.equal(v.results[0].exit_code, 3);
  const r = await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence });
  assert.match(r.error, /server-run verification has not passed/);
  assert.equal(e.store.get(t.id).state, "verifying");
  fs.writeFileSync(path.join(project, "check.mjs"), "process.exit(0)\n");
  assert.equal((await e.call("task_verify", { id: t.id })).passed, true);
  assert.equal((await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1 })).task.state, "approved");
});

test("revision loop: targeted child task, preserved history, loop detection and budget escalation", async () => {
  const e = env();
  const t = await queued(e, { max_revisions: 2 });
  await runToReport(e, t);
  const f1 = [{ criterion: "A1", text: "off by one in the loop bound" }];
  const rev = await e.call("review_decide", { id: t.id, decision: "revise", findings: f1 });
  assert.equal(rev.task.state, "revision_requested");
  const child = rev.revision_task;
  assert.equal(child.parent_id, t.id);
  assert.equal(child.revision, 1);
  assert.equal(child.state, "queued");
  assert.match(child.objective, /off by one/);
  assert.equal(e.store.reports(t.id).length, 1, "previous report preserved");
  const run2 = await runToReport(e, child);
  assert.equal(run2.claim.task.id, child.id, "the revision is dispatched next");
  const same = await e.call("review_decide", { id: child.id, decision: "revise", findings: [{ criterion: "A1", text: "Off by one in the   loop bound" }] });
  assert.equal(same.decision, "escalate");
  assert.equal(same.reason, "repeated_findings");
  assert.equal(same.task.state, "escalated");

  const e2 = env();
  const u = await queued(e2, { max_revisions: 1 });
  await runToReport(e2, u);
  const r1 = await e2.call("review_decide", { id: u.id, decision: "revise", findings: [{ text: "first defect" }] });
  await runToReport(e2, r1.revision_task);
  const r2 = await e2.call("review_decide", { id: r1.revision_task.id, decision: "revise", findings: [{ text: "a different defect" }] });
  assert.equal(r2.reason, "revision_budget_exhausted");
  assert.deepEqual(e2.store.lineage(u.id).map((x) => x.state), ["revision_requested", "escalated"]);
});

test("policy flags: out-of-scope files and risky commands block approval unless explicitly overridden", async () => {
  const project = tmpProject();
  const e = env({ project });
  const t = await queued(e, { contract: { allowed_paths: ["src"] } });
  const rep = GOOD_REPORT({
    files_changed: ["src/ok.js", "/etc/hosts", "docs/readme.md"],
    commands: [{ cmd: "git push origin main", exit_code: 0 }, { cmd: "pip install requests", exit_code: 0 }, { cmd: "rm -rf build", exit_code: 0 }],
  });
  const { report } = await runToReport(e, t, rep);
  const kinds = new Set(report.flags.map((f) => f.kind));
  for (const k of ["outside_root", "outside_allowed_paths", "risky_command"]) assert.ok(kinds.has(k), k);
  const blocked = await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence });
  assert.equal(blocked.code, "policy_flags");
  const forced = await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence, override: { reason: "reviewed: harmless in sandbox" } });
  assert.equal(forced.task.state, "approved");
  assert.ok(e.store.history(t.id).events.some((x) => x.kind === "override"), "override is recorded");
});

test("worker blockers and failures are surfaced, never treated as success", async () => {
  const e = env();
  const t = await queued(e);
  const c = await e.call("worker_claim", {});
  assert.equal((await e.call("worker_fail", { id: t.id, lease_token: c.lease_token, kind: "blocked", reason: "needs credentials" })).task.state, "blocked");
  const st = await e.call("queue_status", {});
  assert.equal(st.needs_attention[0].id, t.id);
  assert.equal((await e.call("task_retry", { id: t.id })).task.state, "queued");
});

test("after a decision the next eligible task is dispatched automatically, and only when one exists", async () => {
  const sent = [];
  const dispatchOptions = { runner: (cmd, args, o, cb) => { sent.push(decodeURIComponent(args[0])); cb(null); }, platform: "darwin", env: {} };
  const e = env({ dispatchOptions });
  const a = await queued(e, { title: "a" });
  await queued(e, { title: "b" });
  await runToReport(e, a);
  const r = await e.call("review_decide", { id: a.id, decision: "approve", criteria: passA1, evidence });
  assert.equal(r.next.sent, true, "next task nudged");
  assert.match(sent[0], new RegExp(e.project.replace(/[/]/g, "\\/")));
  const { claim } = await runToReport(e, e.store.get(a.id));
  const last = await e.call("review_decide", { id: claim.task.id, decision: "approve", criteria: passA1, evidence });
  assert.equal(last.next.sent, false);
  assert.match(last.next.reason, /no eligible task/);
  const held = await queued(e, { title: "c" });
  await runToReport(e, held);
  const hold = await e.call("review_decide", { id: held.id, decision: "approve", criteria: passA1, evidence, dispatch: false });
  assert.equal(hold.next.reason, "auto-dispatch off");
});
