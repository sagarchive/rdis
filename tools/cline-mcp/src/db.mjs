import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { backfillChain } from "./chain.mjs";

export const SCHEMA_VERSION = 4;

const MIGRATIONS = [
  {
    version: 1,
    sql: `
      CREATE TABLE tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_key TEXT NOT NULL,
        worker TEXT NOT NULL DEFAULT 'cline',
        title TEXT NOT NULL,
        objective TEXT NOT NULL,
        plan TEXT NOT NULL DEFAULT '[]',
        acceptance TEXT NOT NULL DEFAULT '[]',
        contract TEXT NOT NULL DEFAULT '{}',
        verify_commands TEXT NOT NULL DEFAULT '[]',
        priority INTEGER NOT NULL DEFAULT 0,
        state TEXT NOT NULL,
        version INTEGER NOT NULL DEFAULT 1,
        parent_id INTEGER REFERENCES tasks(id),
        root_id INTEGER,
        revision INTEGER NOT NULL DEFAULT 0,
        idempotency_key TEXT,
        depends_on TEXT NOT NULL DEFAULT '[]',
        attempts INTEGER NOT NULL DEFAULT 0,
        max_attempts INTEGER NOT NULL DEFAULT 2,
        max_revisions INTEGER NOT NULL DEFAULT 3,
        lease_token TEXT,
        lease_expires_at INTEGER,
        last_heartbeat_at INTEGER,
        cancel_requested INTEGER NOT NULL DEFAULT 0,
        archived INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE UNIQUE INDEX tasks_idem ON tasks(project_key, idempotency_key) WHERE idempotency_key IS NOT NULL;
      CREATE UNIQUE INDEX tasks_one_active_worker ON tasks(worker) WHERE state IN ('claimed','executing');
      CREATE INDEX tasks_queue ON tasks(project_key, state, priority DESC, id);
      CREATE TABLE events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id INTEGER REFERENCES tasks(id),
        project_key TEXT NOT NULL,
        at INTEGER NOT NULL,
        actor TEXT NOT NULL,
        kind TEXT NOT NULL,
        from_state TEXT,
        to_state TEXT,
        data TEXT NOT NULL DEFAULT '{}'
      );
      CREATE INDEX events_task ON events(task_id, id);
      CREATE TABLE reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id INTEGER NOT NULL REFERENCES tasks(id),
        revision INTEGER NOT NULL,
        at INTEGER NOT NULL,
        body TEXT NOT NULL
      );
      CREATE TABLE reviews (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id INTEGER NOT NULL REFERENCES tasks(id),
        revision INTEGER NOT NULL,
        at INTEGER NOT NULL,
        decision TEXT NOT NULL,
        findings TEXT NOT NULL DEFAULT '[]',
        evidence TEXT NOT NULL DEFAULT '[]',
        criteria TEXT NOT NULL DEFAULT '[]'
      );
      CREATE TABLE queue_state (
        project_key TEXT PRIMARY KEY,
        paused INTEGER NOT NULL DEFAULT 0,
        reason TEXT,
        updated_at INTEGER NOT NULL
      );
    `,
  },
  {
    version: 2,
    sql: `
      ALTER TABLE tasks ADD COLUMN finding_hash TEXT;
      ALTER TABLE tasks ADD COLUMN dispatched_at INTEGER;
      CREATE TABLE verifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        task_id INTEGER NOT NULL REFERENCES tasks(id),
        revision INTEGER NOT NULL,
        at INTEGER NOT NULL,
        argv TEXT NOT NULL,
        cwd TEXT NOT NULL,
        exit_code INTEGER,
        timed_out INTEGER NOT NULL DEFAULT 0,
        output_tail TEXT NOT NULL DEFAULT ''
      );
    `,
  },
  {
    version: 3,
    sql: `
      CREATE TRIGGER require_report BEFORE UPDATE OF state ON tasks
      WHEN NEW.state IN ('report_received','verifying','approved') AND NEW.state IS NOT OLD.state
        AND NOT EXISTS (SELECT 1 FROM reports WHERE task_id = NEW.id)
      BEGIN SELECT RAISE(ABORT, 'invariant: a worker report is required before review or approval'); END;
      CREATE TRIGGER require_review BEFORE UPDATE OF state ON tasks
      WHEN NEW.state = 'approved' AND NOT EXISTS (SELECT 1 FROM reviews WHERE task_id = NEW.id AND decision = 'approve')
      BEGIN SELECT RAISE(ABORT, 'invariant: an approving review is required before approval'); END;
      CREATE TRIGGER require_lease BEFORE UPDATE OF state ON tasks
      WHEN NEW.state IN ('claimed','executing') AND NEW.lease_token IS NULL
      BEGIN SELECT RAISE(ABORT, 'invariant: an active task needs a lease token'); END;
      CREATE TRIGGER no_delete_tasks BEFORE DELETE ON tasks
      BEGIN SELECT RAISE(ABORT, 'invariant: tasks are never deleted; cancel or archive them'); END;
      CREATE TRIGGER no_delete_events BEFORE DELETE ON events
      BEGIN SELECT RAISE(ABORT, 'invariant: the audit trail is append-only'); END;
      CREATE TRIGGER no_update_events BEFORE UPDATE ON events
      BEGIN SELECT RAISE(ABORT, 'invariant: the audit trail is append-only'); END;
    `,
  },
  {
    version: 4,
    sql: `
      CREATE TABLE event_chain (
        event_id INTEGER PRIMARY KEY REFERENCES events(id),
        prev_hash TEXT NOT NULL,
        hash TEXT NOT NULL
      );
      CREATE TRIGGER no_update_chain BEFORE UPDATE ON event_chain
      BEGIN SELECT RAISE(ABORT, 'invariant: the event chain is append-only'); END;
      CREATE TRIGGER no_delete_chain BEFORE DELETE ON event_chain
      BEGIN SELECT RAISE(ABORT, 'invariant: the event chain is append-only'); END;
      CREATE TABLE threads (
        id TEXT NOT NULL,
        project_key TEXT NOT NULL,
        task_id INTEGER,
        turns_since_user INTEGER NOT NULL DEFAULT 0,
        chars INTEGER NOT NULL DEFAULT 0,
        escalated INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        PRIMARY KEY (project_key, id)
      );
      CREATE TABLE agent_state (
        project_key TEXT NOT NULL,
        agent TEXT NOT NULL,
        muted INTEGER NOT NULL DEFAULT 0,
        PRIMARY KEY (project_key, agent)
      );
    `,
    js: (db) => backfillChain(db),
  },
];

function retryLocked(fn, tries = 100) {
  for (let i = 0; ; i++) {
    try { return fn(); } catch (e) {
      if (i >= tries || !/locked|busy/i.test(e.message)) throw e;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 50);
    }
  }
}

export function openDb(file) {
  if (file !== ":memory:") fs.mkdirSync(path.dirname(file), { recursive: true });
  const db = new DatabaseSync(file);
  db.exec("PRAGMA busy_timeout = 10000");
  retryLocked(() => db.exec("PRAGMA journal_mode = WAL"));
  db.exec("PRAGMA foreign_keys = ON; PRAGMA synchronous = NORMAL;");
  retryLocked(() => migrate(db));
  return db;
}

export function currentVersion(db) {
  const has = db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name='meta'").get();
  if (!has) return 0;
  const row = db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get();
  return row ? Number(row.value) : 0;
}

export function migrate(db) {
  db.exec("BEGIN IMMEDIATE");
  let applied = 0;
  try {
    db.exec("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)");
    const v = currentVersion(db);
    if (v > SCHEMA_VERSION) throw new Error(`database schema ${v} is newer than this server (${SCHEMA_VERSION}); refusing to run`);
    for (const m of MIGRATIONS.filter((m) => m.version > v)) {
      try {
        db.exec(m.sql);
        if (m.js) m.js(db);
      } catch (e) {
        throw new Error(`migration ${m.version} failed and was rolled back: ${e.message}`);
      }
      db.prepare("INSERT INTO meta(key,value) VALUES('schema_version',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").run(String(m.version));
      applied++;
    }
    db.exec("COMMIT");
  } catch (e) {
    try { db.exec("ROLLBACK"); } catch {}
    throw e;
  }
  return applied;
}

const depth = new WeakMap();

export function tx(db, fn) {
  const d = depth.get(db) ?? 0;
  if (d > 0) {
    const sp = `sp${d}`;
    db.exec(`SAVEPOINT ${sp}`);
    depth.set(db, d + 1);
    try {
      const out = fn();
      db.exec(`RELEASE ${sp}`);
      return out;
    } catch (e) {
      db.exec(`ROLLBACK TO ${sp}`);
      db.exec(`RELEASE ${sp}`);
      throw e;
    } finally {
      depth.set(db, d);
    }
  }
  db.exec("BEGIN IMMEDIATE");
  depth.set(db, 1);
  try {
    const out = fn();
    db.exec("COMMIT");
    return out;
  } catch (e) {
    try { db.exec("ROLLBACK"); } catch {}
    throw e;
  } finally {
    depth.set(db, 0);
  }
}
