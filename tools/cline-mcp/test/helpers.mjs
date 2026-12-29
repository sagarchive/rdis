import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { openDb } from "../src/db.mjs";
import { Store } from "../src/store.mjs";
import { makeTools } from "../src/tools.mjs";
import { createHandler } from "../src/mcp.mjs";

export function tmpProject(name = "proj") {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), `cm-${name}-`)));
  fs.mkdirSync(path.join(dir, ".git"));
  return dir;
}

export function clock(start = 1_700_000_000_000) {
  const c = { t: start, now: () => c.t, advance(ms) { c.t += ms; } };
  return c;
}

export function env({ file = ":memory:", project = tmpProject(), clk = clock(), verifyOptions, dispatchOptions = { env: { CLINE_MCP_TRIGGER: "off" } } } = {}) {
  const db = openDb(file);
  const store = new Store(db, { now: clk.now });
  const tools = makeTools({ store, defaultProject: project, verifyOptions, dispatchOptions });
  const handle = createHandler(tools);
  let n = 0;
  const call = async (name, args = {}) => {
    const r = await handle({ jsonrpc: "2.0", id: ++n, method: "tools/call", params: { name, arguments: args } });
    const body = JSON.parse(r.result.content[0].text);
    return r.result.isError ? { error: body.error, code: body.code } : body;
  };
  return { db, store, tools, call, project, clk, handle };
}

export const GOOD_REPORT = (extra = {}) => ({
  summary: "implemented", files_changed: [], commands: [{ cmd: "node -e 0", exit_code: 0 }],
  tests: { passed: 1, failed: 0, skipped: 0 }, limitations: [], blockers: [], ...extra,
});

export const AC = [{ id: "A1", text: "behaves" }];

export async function queued(e, over = {}) {
  const r = await e.call("task_create", { title: "t", objective: "o", acceptance: AC, queue: true, ...over });
  if (r.error) throw new Error(r.error);
  return r.task;
}

export async function runToReport(e, task, report = GOOD_REPORT()) {
  const c = await e.call("worker_claim", { project_key: task.project_key });
  if (!c.task) throw new Error(`claim failed: ${c.reason}`);
  await e.call("worker_heartbeat", { id: c.task.id, lease_token: c.lease_token });
  const r = await e.call("worker_report", { id: c.task.id, lease_token: c.lease_token, report });
  return { claim: c, report: r };
}

export const evidence = [{ cmd: "node -e 0", exit_code: 0 }];
export const passA1 = [{ id: "A1", pass: true, evidence: "checked" }];
