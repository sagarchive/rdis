import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import http from "node:http";
import { fileURLToPath } from "node:url";
import { env, queued, runToReport } from "./helpers.mjs";
import { createDashboard } from "../dashboard.mjs";

const get = (port, p, { method = "GET", host } = {}) => new Promise((resolve, reject) => {
  const req = http.request({ host: "127.0.0.1", port, path: p, method, headers: host ? { Host: host } : {} }, (res) => {
    let b = ""; res.on("data", (d) => (b += d)); res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: b }));
  });
  req.on("error", reject); req.end();
});

test("dashboard is read-only, host-checked, CSP-protected and shows live queue data", async () => {
  const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "cm-dash-")), "t.db");
  const e = env({ file });
  const t = await queued(e, { title: "<img src=x onerror=alert(1)> fix" });
  await runToReport(e, t);
  const { server, db } = createDashboard(file);
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const page = await get(port, "/");
    assert.equal(page.status, 200);
    assert.match(page.headers["content-security-policy"], /default-src 'none'; script-src 'nonce-/);
    assert.ok(!/innerHTML|document\.write|eval\(/.test(page.body), "page renders with textContent only");
    const projects = JSON.parse((await get(port, "/api/projects")).body);
    assert.equal(projects[0].project_key, e.project);
    const q = `?project=${encodeURIComponent(e.project)}`;
    const status = JSON.parse((await get(port, `/api/status${q}`)).body);
    assert.equal(status.awaiting_review[0].id, t.id);
    const hist = JSON.parse((await get(port, `/api/task/${t.id}`)).body);
    assert.equal(hist.events.at(-1).to_state, "report_received");
    assert.equal(hist.task.title.includes("<img"), true, "data is returned raw as JSON; the page never parses it as HTML");
    assert.equal((await get(port, "/api/task/999")).status, 404);
    assert.equal((await get(port, "/api/task/1", { method: "POST" })).status, 405);
    assert.equal((await get(port, "/api/task/1", { method: "DELETE" })).status, 405);
    assert.equal((await get(port, "/", { host: "evil.example.com" })).status, 403, "DNS-rebinding style Host rejected");
    assert.throws(() => db.exec("DELETE FROM tasks"), /readonly|read-only|attempt to write/i, "the connection itself cannot write");
  } finally {
    await new Promise((r) => server.close(r));
    db.close();
  }
});
