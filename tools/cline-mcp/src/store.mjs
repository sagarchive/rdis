import crypto from "node:crypto";
import path from "node:path";
import { tx } from "./db.mjs";
import { allowed, TransitionError, WORKER_BUSY, REVIEW_PENDING, TERMINAL } from "./machine.mjs";
import { appendChain } from "./chain.mjs";
import { LIMITS, assertString, assertStringList, redact, redactDeep, injectionMarkers, riskyCommand, insideRoot, buildContract } from "./security.mjs";

const JSON_FIELDS = ["plan", "acceptance", "contract", "verify_commands", "depends_on"];
const EDITABLE = new Set(["draft", "planned", "queued"]);
const DEFAULT_LEASE_S = 900;

export class Store {
  constructor(db, { now = () => Date.now() } = {}) {
    this.db = db;
    this.now = now;
  }

  parse(row) {
    if (!row) return null;
    const t = { ...row };
    for (const f of JSON_FIELDS) t[f] = JSON.parse(t[f]);
    return t;
  }

  get(id) {
    return this.parse(this.db.prepare("SELECT * FROM tasks WHERE id = ?").get(id));
  }

  require(id) {
    const t = this.get(id);
    if (!t) throw new TransitionError(`task #${id} not found`, "not_found");
    return t;
  }

  event(taskId, projectKey, actor, kind, from, to, data = {}) {
    const clean = redactDeep(data).value;
    tx(this.db, () => {
      const info = this.db.prepare("INSERT INTO events(task_id, project_key, at, actor, kind, from_state, to_state, data) VALUES (?,?,?,?,?,?,?,?)")
        .run(taskId, projectKey, this.now(), actor, kind, from, to, JSON.stringify(clean));
      appendChain(this.db, Number(info.lastInsertRowid));
    });
  }

  move(id, to, actor, { expectVersion, patch = {}, kind = "transition", data = {} } = {}) {
    const t = this.require(id);
    if (expectVersion !== undefined && expectVersion !== t.version)
      throw new TransitionError(`stale update: task #${id} is at version ${t.version}, you sent ${expectVersion}`, "stale_version");
    if (!allowed(t.state, to, actor))
      throw new TransitionError(`${actor} cannot move task #${id} from ${t.state} to ${to}`, "invalid_transition");
    const cols = ["state = ?", "version = version + 1", "updated_at = ?"];
    const vals = [to, this.now()];
    for (const [k, v] of Object.entries(patch)) {
      cols.push(`${k} = ?`);
      vals.push(JSON_FIELDS.includes(k) ? JSON.stringify(v) : v);
    }
    const info = this.db.prepare(`UPDATE tasks SET ${cols.join(", ")} WHERE id = ? AND version = ?`).run(...vals, id, t.version);
    if (info.changes !== 1) throw new TransitionError(`concurrent update on task #${id}`, "stale_version");
    this.event(id, t.project_key, actor, kind, t.state, to, data);
    return this.require(id);
  }

  validateCriteria(acceptance) {
    if (!Array.isArray(acceptance) || acceptance.length === 0) throw new Error("acceptance must list at least one criterion");
    const seen = new Set();
    return acceptance.map((a, i) => {
      const id = typeof a === "string" ? `AC${i + 1}` : String(a.id ?? `AC${i + 1}`);
      const text = assertString(typeof a === "string" ? a : a.text, `acceptance[${i}].text`, LIMITS.item);
      if (seen.has(id)) throw new Error(`duplicate acceptance id ${id}`);
      seen.add(id);
      return { id, text, mandatory: typeof a === "object" && a.mandatory === false ? false : true };
    });
  }

  validateContract(projectKey, contract = {}) {
    const root = contract.root || projectKey;
    if (!insideRoot(projectKey, root)) throw new Error(`contract.root ${root} is outside the project`);
    const lists = {};
    for (const k of ["allowed_paths", "prohibited_paths"]) {
      const v = contract[k] ?? [];
      assertStringList(v, `contract.${k}`);
      v.forEach((p) => { if (!insideRoot(root, p)) throw new Error(`contract.${k} entry ${p} is outside the root`); });
      lists[k] = v;
    }
    return { root, ...lists };
  }

  validateVerify(cmds = []) {
    if (!Array.isArray(cmds)) throw new Error("verify_commands must be an array of argv arrays");
    return cmds.map((c, i) => {
      if (!Array.isArray(c) || !c.length || c.some((x) => typeof x !== "string")) throw new Error(`verify_commands[${i}] must be a non-empty array of strings`);
      return c;
    });
  }

  create(a) {
    const actor = a.actor || "claude";
    if (!["claude", "human"].includes(actor)) throw new TransitionError("only claude or human may create tasks", "forbidden");
    const projectKey = assertString(a.project_key, "project_key", 1000);
    const title = redact(assertString(a.title, "title", LIMITS.title)).text;
    const objective = redact(assertString(a.objective, "objective", LIMITS.objective)).text;
    const plan = assertStringList(a.plan ?? [], "plan").map((x) => redact(x).text);
    const acceptance = a.acceptance !== undefined || a.queue ? this.validateCriteria(a.acceptance) : [];
    const contract = this.validateContract(projectKey, a.contract);
    const verify = this.validateVerify(a.verify_commands);
    const deps = (a.depends_on ?? []).map(Number);
    if (deps.some((d) => !Number.isInteger(d))) throw new Error("depends_on must be task ids");
    return tx(this.db, () => {
      if (a.idempotency_key) {
        const dup = this.db.prepare("SELECT id FROM tasks WHERE project_key = ? AND idempotency_key = ?").get(projectKey, a.idempotency_key);
        if (dup) return { task: this.get(dup.id), duplicate: true };
      }
      for (const d of deps) {
        const dt = this.get(d);
        if (!dt || dt.project_key !== projectKey) throw new Error(`dependency #${d} is not a task of this project`);
      }
      const now = this.now();
      const info = this.db.prepare(`INSERT INTO tasks(project_key, title, objective, plan, acceptance, contract, verify_commands, priority, state, parent_id, root_id, revision,
        idempotency_key, depends_on, max_attempts, max_revisions, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
        .run(projectKey, title, objective, JSON.stringify(plan), JSON.stringify(acceptance), JSON.stringify(contract), JSON.stringify(verify), a.priority ?? 0, "draft",
          a.parent_id ?? null, a.root_id ?? null, a.revision ?? 0, a.idempotency_key ?? null, JSON.stringify(deps), a.max_attempts ?? 2, a.max_revisions ?? 3, now, now);
      const id = Number(info.lastInsertRowid);
      if (!a.root_id) this.db.prepare("UPDATE tasks SET root_id = ? WHERE id = ?").run(id, id);
      const flags = injectionMarkers(`${title}\n${objective}\n${plan.join("\n")}`);
      this.event(id, projectKey, actor, "created", null, "draft", { injection_markers: flags });
      if (a.queue) {
        this.move(id, "planned", actor);
        this.move(id, "queued", actor);
      }
      return { task: this.get(id), duplicate: false, warnings: flags.length ? ["task text contains instruction-override phrasing; it is treated as data"] : [] };
    });
  }

  plan(id, actor, { plan, acceptance, expect_version }) {
    return tx(this.db, () => {
      const t = this.require(id);
      if (!EDITABLE.has(t.state)) throw new TransitionError(`task #${id} is ${t.state}; plans change only before execution`, "not_editable");
      const patch = {};
      if (plan) patch.plan = assertStringList(plan, "plan").map((x) => redact(x).text);
      if (acceptance) patch.acceptance = this.validateCriteria(acceptance);
      const to = t.state === "draft" ? "planned" : t.state;
      return t.state === to
        ? this.edit(id, actor, { ...patch, expect_version })
        : this.move(id, to, actor, { expectVersion: expect_version, patch, kind: "planned" });
    });
  }

  approveQueue(id, actor, expectVersion) {
    return tx(this.db, () => {
      const t = this.require(id);
      if (!t.acceptance.length) throw new TransitionError("a task needs acceptance criteria before it can be queued", "missing_acceptance");
      return this.move(id, "queued", actor, { expectVersion, kind: "queued" });
    });
  }

  edit(id, actor, a) {
    if (!["claude", "human"].includes(actor)) throw new TransitionError("only claude or human may edit tasks", "forbidden");
    return tx(this.db, () => {
      const t = this.require(id);
      if (!EDITABLE.has(t.state)) throw new TransitionError(`task #${id} is ${t.state}; only draft, planned or queued tasks can be edited`, "not_editable");
      if (a.expect_version !== undefined && a.expect_version !== t.version)
        throw new TransitionError(`stale update: task #${id} is at version ${t.version}, you sent ${a.expect_version}`, "stale_version");
      const set = {};
      if (a.title !== undefined) set.title = redact(assertString(a.title, "title", LIMITS.title)).text;
      if (a.objective !== undefined) set.objective = redact(assertString(a.objective, "objective", LIMITS.objective)).text;
      if (a.plan !== undefined) set.plan = assertStringList(a.plan, "plan").map((x) => redact(x).text);
      if (a.acceptance !== undefined) set.acceptance = this.validateCriteria(a.acceptance);
      if (a.contract !== undefined) set.contract = this.validateContract(t.project_key, a.contract);
      if (a.verify_commands !== undefined) set.verify_commands = this.validateVerify(a.verify_commands);
      if (a.priority !== undefined) { if (!Number.isInteger(a.priority)) throw new Error("priority must be an integer"); set.priority = a.priority; }
      if (a.depends_on !== undefined) set.depends_on = a.depends_on.map(Number);
      if (!Object.keys(set).length) throw new Error("nothing to change");
      const cols = Object.keys(set).map((k) => `${k} = ?`).concat("version = version + 1", "updated_at = ?");
      const vals = Object.entries(set).map(([k, v]) => (JSON_FIELDS.includes(k) ? JSON.stringify(v) : v));
      this.db.prepare(`UPDATE tasks SET ${cols.join(", ")} WHERE id = ?`).run(...vals, this.now(), id);
      this.event(id, t.project_key, actor, "edited", t.state, t.state, { fields: Object.keys(set) });
      return this.require(id);
    });
  }

  cancel(id, actor, reason = "", expectVersion) {
    return tx(this.db, () => {
      const t = this.require(id);
      const active = WORKER_BUSY.has(t.state);
      const next = this.move(id, "cancelled", actor, {
        expectVersion, kind: active ? "cancelled_active" : "cancelled",
        patch: { cancel_requested: active ? 1 : 0, lease_token: null, lease_expires_at: null }, data: { reason },
      });
      return next;
    });
  }

  setPaused(projectKey, paused, actor, reason = "") {
    return tx(this.db, () => {
      this.db.prepare(`INSERT INTO queue_state(project_key, paused, reason, updated_at) VALUES (?,?,?,?)
        ON CONFLICT(project_key) DO UPDATE SET paused = excluded.paused, reason = excluded.reason, updated_at = excluded.updated_at`)
        .run(projectKey, paused ? 1 : 0, reason, this.now());
      this.event(null, projectKey, actor, paused ? "queue_paused" : "queue_resumed", null, null, { reason });
      return { project_key: projectKey, paused };
    });
  }

  isPaused(projectKey) {
    return !!this.db.prepare("SELECT paused FROM queue_state WHERE project_key = ?").get(projectKey)?.paused;
  }

  waitingOn(t) {
    return t.depends_on.filter((d) => this.db.prepare("SELECT state FROM tasks WHERE id = ?").get(d)?.state !== "approved");
  }

  reap() {
    return tx(this.db, () => {
      const now = this.now();
      const stale = this.db.prepare("SELECT id FROM tasks WHERE state IN ('claimed','executing') AND (lease_expires_at IS NULL OR lease_expires_at < ?)").all(now);
      const out = [];
      for (const { id } of stale) {
        const t = this.require(id);
        const retry = t.attempts < t.max_attempts;
        const to = retry ? "queued" : "failed";
        this.move(id, to, "system", { kind: "lease_expired", patch: { lease_token: null, lease_expires_at: null }, data: { attempts: t.attempts, max_attempts: t.max_attempts } });
        out.push({ id, to });
      }
      return out;
    });
  }

  hasEligible(projectKey) {
    if (this.isPaused(projectKey)) return false;
    if (this.db.prepare("SELECT 1 FROM tasks WHERE project_key = ? AND state IN ('report_received','verifying') LIMIT 1").get(projectKey)) return false;
    if (this.db.prepare("SELECT 1 FROM tasks WHERE worker = 'cline' AND state IN ('claimed','executing') LIMIT 1").get()) return false;
    return this.db.prepare("SELECT * FROM tasks WHERE project_key = ? AND state = 'queued' AND archived = 0 ORDER BY priority DESC, id").all(projectKey)
      .some((r) => this.waitingOn(this.parse(r)).length === 0);
  }

  claim({ project_key, worker = "cline", lease_s = DEFAULT_LEASE_S }) {
    assertString(project_key, "project_key", 1000);
    return tx(this.db, () => {
      this.reap();
      const busy = this.db.prepare("SELECT id, project_key FROM tasks WHERE worker = ? AND state IN ('claimed','executing')").get(worker);
      if (busy) return { task: null, reason: "worker_busy", active_task: busy.id, active_project: busy.project_key === project_key ? "this" : "other" };
      if (this.isPaused(project_key)) return { task: null, reason: "paused" };
      const gate = this.db.prepare("SELECT id FROM tasks WHERE project_key = ? AND state IN ('report_received','verifying') LIMIT 1").get(project_key);
      if (gate) return { task: null, reason: "awaiting_review", blocking_task: gate.id };
      const rows = this.db.prepare("SELECT * FROM tasks WHERE project_key = ? AND state = 'queued' AND archived = 0 ORDER BY priority DESC, id ASC").all(project_key);
      const next = rows.map((r) => this.parse(r)).find((t) => this.waitingOn(t).length === 0);
      if (!next) return { task: null, reason: rows.length ? "waiting_on_dependencies" : "empty" };
      const token = crypto.randomBytes(16).toString("hex");
      const now = this.now();
      const claimed = this.move(next.id, "claimed", "cline", {
        kind: "claimed",
        patch: { lease_token: token, lease_expires_at: now + lease_s * 1000, last_heartbeat_at: now, attempts: next.attempts + 1, dispatched_at: next.dispatched_at ?? now },
        data: { attempt: next.attempts + 1, lease_s },
      });
      return { task: claimed, lease_token: token, contract: buildContract(claimed) };
    });
  }

  leased(id, token, states) {
    const t = this.require(id);
    if (!t.lease_token || t.lease_token !== token) throw new TransitionError(`stale or wrong lease token for task #${id}`, "stale_lease");
    if (!states.includes(t.state)) throw new TransitionError(`task #${id} is ${t.state}, not ${states.join("/")}`, "stale_lease");
    return t;
  }

  heartbeat(id, token, { progress, lease_s = DEFAULT_LEASE_S } = {}) {
    return tx(this.db, () => {
      const t = this.require(id);
      if (t.state === "cancelled" || t.cancel_requested) return { cancelled: true, state: t.state };
      this.leased(id, token, ["claimed", "executing"]);
      const now = this.now();
      const patch = { lease_expires_at: now + lease_s * 1000, last_heartbeat_at: now };
      const next = t.state === "claimed"
        ? this.move(id, "executing", "cline", { kind: "started", patch })
        : (this.db.prepare("UPDATE tasks SET lease_expires_at = ?, last_heartbeat_at = ?, updated_at = ?, version = version + 1 WHERE id = ?").run(patch.lease_expires_at, now, now, id), this.require(id));
      if (progress) this.event(id, t.project_key, "cline", "progress", next.state, next.state, { progress: String(progress).slice(0, 2000) });
      return { cancelled: false, state: next.state, lease_expires_at: next.lease_expires_at };
    });
  }

  validateReport(r, task) {
    const errors = [];
    if (!r || typeof r !== "object") return ["report must be an object"];
    if (typeof r.summary !== "string" || !r.summary.trim()) errors.push("summary is required");
    if (!Array.isArray(r.files_changed)) errors.push("files_changed must be an array");
    if (!Array.isArray(r.commands) || r.commands.some((c) => typeof c?.cmd !== "string" || !Number.isInteger(c?.exit_code)))
      errors.push("commands must be an array of {cmd, exit_code:int} for commands actually run");
    if (!r.tests || typeof r.tests !== "object") errors.push("tests must be an object {passed, failed, skipped, not_run}");
    if (!Array.isArray(r.limitations)) errors.push("limitations must be an array (empty if none)");
    if (!Array.isArray(r.blockers)) errors.push("blockers must be an array (empty if none)");
    if (JSON.stringify(r).length > LIMITS.report) errors.push(`report exceeds ${LIMITS.report} characters`);
    if (!errors.length && r.tests.failed > 0 && r.blockers.length === 0 && r.limitations.length === 0)
      errors.push("tests failed but no limitation or blocker is declared");
    return errors;
  }

  scanReport(r, task) {
    const flags = [];
    const root = task.contract.root || task.project_key;
    const abs = (x) => (path.isAbsolute(x) ? x : path.join(root, x));
    for (const f of r.files_changed || []) {
      const p = typeof f === "string" ? f : f?.path;
      if (typeof p !== "string") continue;
      const file = abs(p);
      if (!insideRoot(root, file)) flags.push({ kind: "outside_root", detail: p });
      else if (task.contract.allowed_paths?.length && !task.contract.allowed_paths.some((a) => insideRoot(abs(a), file)))
        flags.push({ kind: "outside_allowed_paths", detail: p });
      if (task.contract.prohibited_paths?.some((a) => insideRoot(abs(a), file))) flags.push({ kind: "prohibited_path", detail: p });
    }
    for (const c of r.commands || []) for (const why of riskyCommand(c.cmd)) flags.push({ kind: "risky_command", detail: `${why}: ${String(c.cmd).slice(0, 200)}` });
    for (const m of injectionMarkers(r)) flags.push({ kind: "injection_phrasing", detail: m });
    return flags;
  }

  report(id, token, report) {
    return tx(this.db, () => {
      const t = this.leased(id, token, ["claimed", "executing"]);
      const errors = this.validateReport(report, t);
      if (errors.length) {
        this.event(id, t.project_key, "cline", "report_rejected", t.state, t.state, { errors });
        return { accepted: false, errors };
      }
      const { value: clean, count } = redactDeep(report);
      const flags = this.scanReport(clean, t);
      clean._flags = flags;
      this.db.prepare("INSERT INTO reports(task_id, revision, at, body) VALUES (?,?,?,?)").run(id, t.revision, this.now(), JSON.stringify(clean));
      const next = this.move(id, "report_received", "cline", {
        kind: "report_received", patch: { lease_token: null, lease_expires_at: null }, data: { redactions: count, flags: flags.length },
      });
      return { accepted: true, state: next.state, flags };
    });
  }

  workerFail(id, token, kind, reason) {
    return tx(this.db, () => {
      const t = this.leased(id, token, ["claimed", "executing"]);
      const to = kind === "blocked" ? "blocked" : "failed";
      return this.move(id, to, "cline", { kind, patch: { lease_token: null, lease_expires_at: null }, data: { reason: String(reason).slice(0, 2000) } });
    });
  }

  startVerification(id, actor) {
    return tx(this.db, () => this.move(id, "verifying", actor, { kind: "verification_started" }));
  }

  reports(id) {
    return this.db.prepare("SELECT * FROM reports WHERE task_id = ? ORDER BY id").all(id).map((r) => ({ ...r, body: JSON.parse(r.body) }));
  }

  latestReport(id) {
    return this.reports(id).at(-1)?.body ?? null;
  }

  recordVerification(taskId, rev, argv, cwd, result) {
    this.db.prepare("INSERT INTO verifications(task_id, revision, at, argv, cwd, exit_code, timed_out, output_tail) VALUES (?,?,?,?,?,?,?,?)")
      .run(taskId, rev, this.now(), JSON.stringify(argv), cwd, result.exit_code, result.timed_out ? 1 : 0, redact(result.output_tail || "").text);
    const t = this.require(taskId);
    this.event(taskId, t.project_key, "system", "verification_run", t.state, t.state, { argv, exit_code: result.exit_code, timed_out: !!result.timed_out });
  }

  verifications(id, revision) {
    const rows = this.db.prepare("SELECT * FROM verifications WHERE task_id = ? ORDER BY id").all(id).map((r) => ({ ...r, argv: JSON.parse(r.argv) }));
    return revision === undefined ? rows : rows.filter((r) => r.revision === revision);
  }

  findingHash(findings) {
    const norm = findings.map((f) => `${f.criterion ?? ""}|${String(f.text).toLowerCase().replace(/\s+/g, " ").trim()}`).sort().join("\n");
    return crypto.createHash("sha256").update(norm).digest("hex").slice(0, 16);
  }

  review(id, actor, a) {
    try {
      return this.reviewTx(id, actor, a);
    } catch (e) {
      if (e instanceof TransitionError && ["approval_requires_evidence", "policy_flags", "stale_version"].includes(e.code)) {
        const t = this.get(id);
        if (t) tx(this.db, () => this.event(id, t.project_key, actor, "review_refused", t.state, t.state, { code: e.code, message: e.message }));
      }
      throw e;
    }
  }

  reviewTx(id, actor, a) {
    if (!["claude", "human"].includes(actor)) throw new TransitionError("only claude or human may review", "forbidden");
    return tx(this.db, () => {
      let t = this.require(id);
      if (t.state === "report_received") t = this.move(id, "verifying", actor, { kind: "verification_started" });
      if (t.state !== "verifying") throw new TransitionError(`task #${id} is ${t.state}; a review needs a received report`, "invalid_transition");
      if (a.expect_version !== undefined && a.expect_version !== t.version)
        throw new TransitionError(`stale update: task #${id} is at version ${t.version}, you sent ${a.expect_version}`, "stale_version");
      const decision = a.decision;
      if (!["approve", "revise", "escalate", "reject"].includes(decision)) throw new Error("decision must be approve, revise, escalate or reject");
      const findings = (a.findings ?? []).map((f) => ({ criterion: f.criterion ?? null, text: redact(assertString(f.text, "finding.text", LIMITS.item)).text }));
      const evidence = (a.evidence ?? []).map((e) => {
        if (typeof e?.cmd !== "string" || !Number.isInteger(e?.exit_code)) throw new Error("evidence items need {cmd, exit_code:int}");
        return { cmd: redact(e.cmd).text, exit_code: e.exit_code, note: e.note ? redact(String(e.note)).text : undefined };
      });
      const criteria = a.criteria ?? [];
      const report = this.latestReport(id);
      this.db.prepare("INSERT INTO reviews(task_id, revision, at, decision, findings, evidence, criteria) VALUES (?,?,?,?,?,?,?)")
        .run(id, t.revision, this.now(), decision, JSON.stringify(findings), JSON.stringify(evidence), JSON.stringify(criteria));

      if (decision === "approve") {
        if (!report) throw new TransitionError("cannot approve: no worker report exists", "approval_requires_evidence");
        const missing = t.acceptance.filter((c) => c.mandatory).filter((c) => !criteria.some((x) => x.id === c.id && x.pass === true && typeof x.evidence === "string" && x.evidence.trim()));
        if (missing.length) throw new TransitionError(`mandatory criteria not shown to pass with evidence: ${missing.map((m) => m.id).join(", ")}`, "approval_requires_evidence");
        const runs = this.verifications(id, t.revision);
        if (t.verify_commands.length) {
          const ok = t.verify_commands.every((cmd) => {
            const last = [...runs].reverse().find((r) => JSON.stringify(r.argv) === JSON.stringify(cmd));
            return last && last.exit_code === 0 && !last.timed_out;
          });
          if (!ok) throw new TransitionError("cannot approve: server-run verification has not passed for every verify command of this revision", "approval_requires_evidence");
        } else if (!evidence.length) {
          throw new TransitionError("cannot approve without independent evidence (evidence[] with exit codes or verify_commands)", "approval_requires_evidence");
        }
        if (evidence.some((e) => e.exit_code !== 0) && !a.override?.reason)
          throw new TransitionError("evidence contains a non-zero exit code; fix it or record an explicit override reason", "approval_requires_evidence");
        const flags = (report._flags ?? []).filter((f) => f.kind !== "injection_phrasing");
        if (flags.length && !a.override?.reason)
          throw new TransitionError(`report has ${flags.length} policy flag(s) (${[...new Set(flags.map((f) => f.kind))].join(", ")}); review them or record an explicit override reason`, "policy_flags");
        if (a.override?.reason) this.event(id, t.project_key, actor, "override", t.state, t.state, { reason: a.override.reason, flags: flags.length });
        return { task: this.move(id, "approved", actor, { kind: "approved", data: { criteria, evidence: evidence.length } }), decision };
      }

      if (decision === "reject") return { task: this.move(id, "failed", actor, { kind: "rejected", data: { findings } }), decision };
      if (decision === "escalate") return { task: this.move(id, "escalated", actor, { kind: "escalated", data: { findings } }), decision };

      if (!findings.length) throw new Error("revise needs at least one concrete finding");
      const hash = this.findingHash(findings);
      const parent = t.parent_id ? this.get(t.parent_id) : null;
      if (t.revision + 1 > t.max_revisions)
        return { task: this.move(id, "escalated", actor, { kind: "escalated", patch: { finding_hash: hash }, data: { reason: "revision_budget_exhausted", findings } }), decision: "escalate", reason: "revision_budget_exhausted" };
      if (parent?.finding_hash === hash || t.finding_hash === hash)
        return { task: this.move(id, "escalated", actor, { kind: "escalated", patch: { finding_hash: hash }, data: { reason: "repeated_findings", findings } }), decision: "escalate", reason: "repeated_findings" };
      this.move(id, "revision_requested", actor, { kind: "revision_requested", patch: { finding_hash: hash }, data: { findings } });
      const child = this.createRevision(t, findings, hash);
      return { task: this.get(id), revision_task: child, decision };
    });
  }

  createRevision(t, findings, hash) {
    const now = this.now();
    const objective = `${t.objective}\n\nREVISION ${t.revision + 1} of task #${t.id}. Fix ONLY these reviewer findings, keep everything else:\n` +
      findings.map((f, i) => `${i + 1}. ${f.criterion ? `[${f.criterion}] ` : ""}${f.text}`).join("\n");
    const info = this.db.prepare(`INSERT INTO tasks(project_key, title, objective, plan, acceptance, contract, verify_commands, priority, state, parent_id, root_id, revision,
      depends_on, max_attempts, max_revisions, finding_hash, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
      .run(t.project_key, `${t.title} (rev ${t.revision + 1})`, objective.slice(0, LIMITS.objective), JSON.stringify(t.plan), JSON.stringify(t.acceptance), JSON.stringify(t.contract),
        JSON.stringify(t.verify_commands), t.priority + 100, "queued", t.id, t.root_id ?? t.id, t.revision + 1, "[]", t.max_attempts, t.max_revisions, hash, now, now);
    const id = Number(info.lastInsertRowid);
    this.event(id, t.project_key, "system", "revision_created", null, "queued", { parent: t.id, revision: t.revision + 1 });
    return this.get(id);
  }

  retry(id, actor) {
    return tx(this.db, () => this.move(id, "queued", actor, { kind: "retried", patch: { attempts: 0, lease_token: null, lease_expires_at: null, cancel_requested: 0 } }));
  }

  archive(olderThanDays, actor = "system") {
    const cutoff = this.now() - olderThanDays * 86400000;
    return tx(this.db, () => {
      const rows = this.db.prepare("SELECT id, project_key FROM tasks WHERE archived = 0 AND state IN ('approved','cancelled','revision_requested','failed') AND updated_at < ?").all(cutoff);
      for (const r of rows) {
        this.db.prepare("UPDATE tasks SET archived = 1 WHERE id = ?").run(r.id);
        this.event(r.id, r.project_key, actor, "archived", null, null, {});
      }
      return { archived: rows.length };
    });
  }

  history(id) {
    const task = this.require(id);
    return {
      task,
      events: this.db.prepare("SELECT * FROM events WHERE task_id = ? ORDER BY id").all(id).map((e) => ({ ...e, data: JSON.parse(e.data) })),
      reports: this.reports(id),
      reviews: this.db.prepare("SELECT * FROM reviews WHERE task_id = ? ORDER BY id").all(id).map((r) => ({ ...r, findings: JSON.parse(r.findings), evidence: JSON.parse(r.evidence), criteria: JSON.parse(r.criteria) })),
      verifications: this.verifications(id),
    };
  }

  lineage(id) {
    const t = this.require(id);
    return this.db.prepare("SELECT id, revision, state, finding_hash FROM tasks WHERE root_id = ? ORDER BY revision, id").all(t.root_id ?? id);
  }

  list({ project_key, states, limit = 50, include_archived = false }) {
    assertString(project_key, "project_key", 1000);
    const rows = this.db.prepare(`SELECT id, state, title, priority, revision, parent_id, attempts, version, updated_at, depends_on FROM tasks
      WHERE project_key = ? ${include_archived ? "" : "AND archived = 0"} ORDER BY id DESC LIMIT ?`).all(project_key, Math.min(limit, 500));
    return rows.filter((r) => !states || states.includes(r.state)).map((r) => ({ ...r, depends_on: JSON.parse(r.depends_on) }));
  }

  status(projectKey) {
    const counts = Object.fromEntries(this.db.prepare("SELECT state, COUNT(*) n FROM tasks WHERE project_key = ? AND archived = 0 GROUP BY state").all(projectKey).map((r) => [r.state, r.n]));
    const active = this.db.prepare("SELECT id, title, state, last_heartbeat_at, lease_expires_at FROM tasks WHERE worker = 'cline' AND state IN ('claimed','executing')").get() ?? null;
    const queue = this.db.prepare("SELECT id, title, priority, depends_on FROM tasks WHERE project_key = ? AND state = 'queued' AND archived = 0 ORDER BY priority DESC, id").all(projectKey)
      .map((r) => ({ id: r.id, title: r.title, priority: r.priority, waiting_on: this.waitingOn({ depends_on: JSON.parse(r.depends_on) }) }));
    const review = this.db.prepare("SELECT id, title, state FROM tasks WHERE project_key = ? AND state IN ('report_received','verifying')").all(projectKey);
    const attention = this.db.prepare("SELECT id, title, state FROM tasks WHERE project_key = ? AND state IN ('escalated','blocked','failed') AND archived = 0").all(projectKey);
    return { project_key: projectKey, paused: this.isPaused(projectKey), counts, worker_active: active, awaiting_review: review, needs_attention: attention, queue };
  }
}

export { TERMINAL, REVIEW_PENDING };
