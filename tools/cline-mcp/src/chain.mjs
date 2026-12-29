import crypto from "node:crypto";

export const GENESIS = "0".repeat(64);

// The canonical form is re-implemented in verify/verify_chain.py.
export function canonical(r) {
  return JSON.stringify([r.id, r.task_id, r.project_key, r.at, r.actor, r.kind, r.from_state, r.to_state, r.data]);
}

export function hashEvent(prev, r) {
  return crypto.createHash("sha256").update(prev + "\n" + canonical(r)).digest("hex");
}

export function lastHash(db) {
  return db.prepare("SELECT hash FROM event_chain ORDER BY event_id DESC LIMIT 1").get()?.hash ?? GENESIS;
}

export function appendChain(db, id) {
  const r = db.prepare("SELECT * FROM events WHERE id = ?").get(id);
  const prev = lastHash(db);
  db.prepare("INSERT INTO event_chain(event_id, prev_hash, hash) VALUES (?,?,?)").run(id, prev, hashEvent(prev, r));
}

export function backfillChain(db) {
  let prev = lastHash(db);
  const missing = db.prepare("SELECT e.* FROM events e LEFT JOIN event_chain c ON c.event_id = e.id WHERE c.event_id IS NULL ORDER BY e.id").all();
  const ins = db.prepare("INSERT INTO event_chain(event_id, prev_hash, hash) VALUES (?,?,?)");
  for (const r of missing) {
    const h = hashEvent(prev, r);
    ins.run(r.id, prev, h);
    prev = h;
  }
  return missing.length;
}

export function verifyChain(db) {
  const rows = db.prepare("SELECT e.*, c.prev_hash, c.hash FROM events e LEFT JOIN event_chain c ON c.event_id = e.id ORDER BY e.id").all();
  let prev = GENESIS;
  for (const r of rows) {
    if (!r.hash) return { ok: false, count: rows.length, firstBad: r.id, why: "event without chain entry" };
    if (r.prev_hash !== prev) return { ok: false, count: rows.length, firstBad: r.id, why: "chain link broken" };
    if (hashEvent(prev, r) !== r.hash) return { ok: false, count: rows.length, firstBad: r.id, why: "event content does not match its hash" };
    prev = r.hash;
  }
  return { ok: true, count: rows.length, head: prev };
}
