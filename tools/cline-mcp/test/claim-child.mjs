import { openDb } from "../src/db.mjs";
import { Store } from "../src/store.mjs";
const [file, project] = process.argv.slice(2);
const store = new Store(openDb(file));
let out;
try { out = store.claim({ project_key: project }); } catch (e) { out = { error: e.message }; }
process.stdout.write(JSON.stringify({ id: out.task?.id ?? null, reason: out.reason ?? null, error: out.error ?? null }));
