#!/usr/bin/env python3
"""Independent verifier for the cline-mcp event log.

Reads the SQLite file read-only and recomputes the hash chain with no code shared with the server:

    hash_i = sha256(prev_hash + "\\n" + JSON([id, task_id, project_key, at, actor, kind, from_state, to_state, data]))

JSON is serialised the way JavaScript's JSON.stringify does for these values (no spaces, non-ASCII kept as is).
Exit status 0 = chain intact, 1 = tampering or a gap was found, 2 = usage or database error.

    python3 verify/verify_chain.py data/cline-mcp.db
"""
import hashlib
import json
import sqlite3
import sys

GENESIS = "0" * 64


def canonical(row):
    return json.dumps(list(row), ensure_ascii=False, separators=(",", ":"))


def verify(path):
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    rows = db.execute(
        "SELECT e.id, e.task_id, e.project_key, e.at, e.actor, e.kind, e.from_state, e.to_state, e.data, c.prev_hash, c.hash "
        "FROM events e LEFT JOIN event_chain c ON c.event_id = e.id ORDER BY e.id"
    ).fetchall()
    prev = GENESIS
    for r in rows:
        event, prev_hash, stored = r[:9], r[9], r[10]
        if stored is None:
            return False, len(rows), r[0], "event without chain entry"
        if prev_hash != prev:
            return False, len(rows), r[0], "chain link broken"
        want = hashlib.sha256((prev + "\n" + canonical(event)).encode("utf-8")).hexdigest()
        if want != stored:
            return False, len(rows), r[0], "event content does not match its hash"
        prev = stored
    orphans = db.execute("SELECT COUNT(*) FROM event_chain c LEFT JOIN events e ON e.id = c.event_id WHERE e.id IS NULL").fetchone()[0]
    if orphans:
        return False, len(rows), None, f"{orphans} chain entries without an event"
    return True, len(rows), None, prev


def main():
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    try:
        ok, n, bad, info = verify(sys.argv[1])
    except sqlite3.Error as e:
        print(json.dumps({"ok": False, "error": str(e)}))
        return 2
    print(json.dumps({"ok": ok, "events": n, "first_bad_event": bad, "detail": info}))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
