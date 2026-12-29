import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { env, queued, runToReport, passA1, evidence } from "./helpers.mjs";
import { verifyChain, GENESIS } from "../src/chain.mjs";
import { DatabaseSync } from "node:sqlite";

const py = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "verify", "verify_chain.py");
const tmpdb = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), "cm-chain-")), "t.db");
const independent = (file) => spawnSync("python3", [py, file], { encoding: "utf8" });

async function populate(file) {
  const e = env({ file });
  const t = await queued(e, { title: "naïve — ünïcode ✓" });
  await runToReport(e, t);
  await e.call("review_decide", { id: t.id, decision: "approve", criteria: passA1, evidence });
  return e;
}

test("every event is chained, and the in-server and the independent Python verifier agree", async () => {
  const file = tmpdb();
  const e = await populate(file);
  const n = e.db.prepare("SELECT COUNT(*) n FROM events").get().n;
  assert.ok(n >= 8);
  assert.equal(e.db.prepare("SELECT COUNT(*) n FROM event_chain").get().n, n, "one chain entry per event");
  const v = verifyChain(e.db);
  assert.equal(v.ok, true);
  const out = independent(file);
  assert.equal(out.status, 0, out.stdout + out.stderr);
  const j = JSON.parse(out.stdout);
  assert.equal(j.ok, true);
  assert.equal(j.events, n);
  assert.equal(j.detail, v.head, "both implementations arrive at the same head hash");
});

test("the first event chains from the genesis hash", async () => {
  const e = env();
  await queued(e);
  assert.equal(e.db.prepare("SELECT prev_hash FROM event_chain ORDER BY event_id LIMIT 1").get().prev_hash, GENESIS);
});

test("tampering with an event, a link or a missing entry is caught by both verifiers", async () => {
  for (const attack of ["edit", "relink", "gap"]) {
    const file = tmpdb();
    const e = await populate(file);
    e.db.close();
    const raw = new DatabaseSync(file);
    if (attack === "edit") { raw.exec("DROP TRIGGER no_update_events"); raw.exec("UPDATE events SET actor = 'user' WHERE id = 3"); }
    if (attack === "relink") { raw.exec("DROP TRIGGER no_update_chain"); raw.exec("UPDATE event_chain SET prev_hash = CASE substr(prev_hash, 1, 1) WHEN 'f' THEN '0' ELSE 'f' END || substr(prev_hash, 2) WHERE event_id = 4"); }
    if (attack === "gap") { raw.exec("DROP TRIGGER no_delete_chain"); raw.exec("DELETE FROM event_chain WHERE event_id = 5"); }
    const inServer = verifyChain(raw);
    raw.close();
    assert.equal(inServer.ok, false, `${attack}: server verifier`);
    const out = independent(file);
    assert.equal(out.status, 1, `${attack}: independent verifier -> ${out.stdout}`);
  }
});

test("the chain cannot be rewritten through normal SQL", async () => {
  const e = env();
  await queued(e);
  assert.throws(() => e.db.exec("UPDATE event_chain SET hash = 'x'"), /append-only/);
  assert.throws(() => e.db.exec("DELETE FROM event_chain"), /append-only/);
});

test("migrating a v3 database backfills the chain over existing events", async () => {
  const file = tmpdb();
  const e = await populate(file);
  const n = e.db.prepare("SELECT COUNT(*) n FROM events").get().n;
  e.db.close();
  const raw = new DatabaseSync(file);
  raw.exec("DROP TRIGGER no_update_chain; DROP TRIGGER no_delete_chain; DROP TABLE event_chain; DROP TABLE threads; DROP TABLE agent_state; UPDATE meta SET value = '3' WHERE key = 'schema_version'");
  raw.close();
  const e2 = env({ file });
  assert.equal(e2.db.prepare("SELECT COUNT(*) n FROM event_chain").get().n, n);
  assert.equal(verifyChain(e2.db).ok, true);
  assert.equal(independent(file).status, 0);
});
