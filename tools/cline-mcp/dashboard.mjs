#!/usr/bin/env node
import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { openDb } from "./src/db.mjs";
import { Store } from "./src/store.mjs";
import { probeCline } from "./src/probe.mjs";

const PAGE = (nonce) => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>cline-mcp</title><style>
:root{--bg:#f7f7f4;--fg:#1c1d1f;--mute:#62666d;--line:#d9dad5;--card:#fff;--ok:#1f7a3d;--warn:#a15c00;--bad:#b3261e;--acc:#3b5bdb}
@media(prefers-color-scheme:dark){:root{--bg:#16171a;--fg:#ececea;--mute:#9a9ea6;--line:#32343a;--card:#1e2024;--ok:#5fcf80;--warn:#e0a23a;--bad:#ff8a80;--acc:#8ea2ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 system-ui,sans-serif;padding:16px}
main{max-width:1000px;margin:0 auto;display:grid;gap:16px}h1{font-size:18px;margin:0}h2{font-size:13px;text-transform:uppercase;letter-spacing:.06em;color:var(--mute);margin:0 0 8px}
.card{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;min-width:0}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
select,button{font:inherit;color:inherit;background:var(--card);border:1px solid var(--line);border-radius:6px;padding:4px 8px}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:5px 6px;border-bottom:1px solid var(--line);vertical-align:top}tr[data-id]{cursor:pointer}tr[data-id]:hover{background:var(--bg)}
.pill{display:inline-block;padding:0 8px;border-radius:99px;border:1px solid var(--line);font-size:12px}.approved{color:var(--ok)}.failed,.escalated,.blocked{color:var(--bad)}.executing,.claimed,.verifying,.report_received{color:var(--acc)}.queued{color:var(--warn)}
.mono{font:12px ui-monospace,monospace;overflow-wrap:anywhere}.scroll{overflow-x:auto}.ev{border-left:2px solid var(--line);padding-left:10px;margin:6px 0}
</style></head><body><main>
<div class="row"><h1>cline-mcp</h1><select id="project" aria-label="project"></select><span id="probe" class="pill"></span><span id="paused" class="pill"></span><span class="mono" id="stamp"></span></div>
<div class="card"><h2>Now</h2><div id="now"></div></div>
<div class="card"><h2>Queue</h2><div class="scroll"><table id="queue"></table></div></div>
<div class="card"><h2>Needs attention</h2><div class="scroll"><table id="attention"></table></div></div>
<div class="card"><h2>Recent tasks</h2><div class="scroll"><table id="tasks"></table></div></div>
<div class="card" id="detail" hidden><h2 id="dtitle">Task</h2><div id="dbody"></div></div>
</main><script nonce="${nonce}">
const $=id=>document.getElementById(id);let project=null;
const el=(t,txt,cls)=>{const e=document.createElement(t);if(txt!==undefined)e.textContent=txt;if(cls)e.className=cls;return e};
const j=async u=>{const r=await fetch(u);if(!r.ok)throw new Error(r.status);return r.json()};
const when=ms=>ms?new Date(ms).toLocaleString():"";
function fill(table,head,rows,click){table.replaceChildren();const h=el("tr");head.forEach(x=>h.append(el("th",x)));table.append(h);
 if(!rows.length){const r=el("tr");const c=el("td","nothing here","mono");c.colSpan=head.length;r.append(c);table.append(r);return}
 rows.forEach(r=>{const tr=el("tr");if(click){tr.dataset.id=r[0];tr.onclick=()=>detail(r[0])}r.forEach((v,i)=>{const td=el("td");if(v&&v.pill){td.append(el("span",v.pill,"pill "+v.pill))}else td.textContent=v??"";tr.append(td)});table.append(tr)})}
async function refresh(){try{
 const ps=await j("/api/projects");const sel=$("project");
 if(!project)project=ps[0]?.project_key??null;
 sel.replaceChildren(...ps.map(p=>{const o=el("option",p.project_key+"  ("+p.n+")");o.value=p.project_key;o.selected=p.project_key===project;return o}));
 if(!project){$("now").textContent="No projects yet.";return}
 const q="?project="+encodeURIComponent(project);const [s,t,pr]=await Promise.all([j("/api/status"+q),j("/api/tasks"+q),j("/api/probe")]);
 $("probe").textContent="Cline: "+pr.state;$("paused").textContent=s.paused?"queue paused":"queue running";
 const now=$("now");now.replaceChildren();
 if(s.worker_active){now.append(el("div","Executing #"+s.worker_active.id+" "+s.worker_active.title+" ("+s.worker_active.state+")"));now.append(el("div","last heartbeat "+when(s.worker_active.last_heartbeat_at)+", lease until "+when(s.worker_active.lease_expires_at),"mono"))}
 else now.append(el("div","Cline has no active task for this server."));
 if(s.awaiting_review.length)now.append(el("div","Awaiting your review: "+s.awaiting_review.map(x=>"#"+x.id).join(", ")));
 fill($("queue"),["#","title","priority","waiting on"],s.queue.map(x=>[x.id,x.title,x.priority,x.waiting_on.join(", ")]),true);
 fill($("attention"),["#","title","state"],s.needs_attention.map(x=>[x.id,x.title,{pill:x.state}]),true);
 fill($("tasks"),["#","title","state","rev","updated"],t.map(x=>[x.id,x.title,{pill:x.state},x.revision,when(x.updated_at)]),true);
 $("stamp").textContent="updated "+new Date().toLocaleTimeString();
}catch(e){$("stamp").textContent="error: "+e.message}}
async function detail(id){const h=await j("/api/task/"+id);$("detail").hidden=false;$("dtitle").textContent="#"+h.task.id+" "+h.task.title+" ("+h.task.state+")";
 const b=$("dbody");b.replaceChildren();
 b.append(el("div","Objective: "+h.task.objective));
 h.task.acceptance.forEach(a=>b.append(el("div","["+a.id+"] "+a.text,"mono")));
 b.append(el("h2","Events"));h.events.forEach(e=>b.append(el("div",new Date(e.at).toLocaleTimeString()+"  "+e.actor+"  "+e.kind+"  "+(e.from_state||"")+" → "+(e.to_state||"")+"  "+(Object.keys(e.data||{}).length?JSON.stringify(e.data).slice(0,300):""),"ev mono")));
 b.append(el("h2","Reports (untrusted worker content)"));h.reports.forEach(r=>b.append(el("div","rev "+r.revision+": "+JSON.stringify(r.body.content?.summary??r.body.summary)+" flags: "+JSON.stringify(r.body.content?._flags??r.body._flags??[]),"ev mono")));
 b.append(el("h2","Reviews"));h.reviews.forEach(r=>b.append(el("div",r.decision+" rev "+r.revision+" findings: "+JSON.stringify(r.findings),"ev mono")));
 b.append(el("h2","Server-run verification"));h.verifications.forEach(v=>b.append(el("div",v.argv.join(" ")+" → exit "+v.exit_code+(v.timed_out?" (timed out)":""),"ev mono")));
 $("detail").scrollIntoView({behavior:"smooth"})}
$("project").onchange=e=>{project=e.target.value;refresh()};
refresh();setInterval(()=>{if(!document.hidden)refresh()},5000);
</script></body></html>`;

export function createDashboard(dbFile, { getNow = Date.now } = {}) {
  if (!fs.existsSync(dbFile)) openDb(dbFile).close();
  const db = new DatabaseSync(dbFile, { readOnly: true });
  db.exec("PRAGMA busy_timeout = 5000");
  const store = new Store(db);
  const send = (res, code, body, type = "application/json", extra = {}) => {
    res.writeHead(code, { "Content-Type": `${type}; charset=utf-8`, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", ...extra });
    res.end(typeof body === "string" ? body : JSON.stringify(body));
  };
  const server = http.createServer((req, res) => {
    const port = server.address().port;
    const host = req.headers.host ?? "";
    if (host !== `127.0.0.1:${port}` && host !== `localhost:${port}`) return send(res, 403, { error: "bad host" });
    if (req.method !== "GET") return send(res, 405, { error: "read-only dashboard" }, "application/json", { Allow: "GET" });
    const url = new URL(req.url, `http://${host}`);
    try {
      if (url.pathname === "/") {
        const nonce = crypto.randomBytes(16).toString("base64");
        return send(res, 200, PAGE(nonce), "text/html", { "Content-Security-Policy": `default-src 'none'; script-src 'nonce-${nonce}'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'` });
      }
      const project = url.searchParams.get("project");
      if (url.pathname === "/api/projects") return send(res, 200, db.prepare("SELECT project_key, COUNT(*) n FROM tasks GROUP BY project_key ORDER BY MAX(updated_at) DESC").all());
      if (url.pathname === "/api/status" && project) return send(res, 200, store.status(project));
      if (url.pathname === "/api/tasks" && project) return send(res, 200, store.list({ project_key: project, limit: 100 }));
      if (url.pathname === "/api/probe") return send(res, 200, probeCline());
      const m = url.pathname.match(/^\/api\/task\/(\d+)$/);
      if (m) {
        const h = store.history(Number(m[1]));
        return send(res, 200, { task: h.task, events: h.events, reviews: h.reviews, verifications: h.verifications.map((v) => ({ ...v, output_tail: undefined })), reports: h.reports.map((r) => ({ revision: r.revision, body: r.body })) });
      }
      return send(res, 404, { error: "not found" });
    } catch (e) {
      return send(res, e.code === "not_found" ? 404 : 500, { error: e.message });
    }
  });
  return { server, db };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const file = process.env.CLINE_MCP_DB ?? path.join(here, "data", "cline-mcp.db");
  const port = Number(process.env.CLINE_MCP_PORT ?? 7700);
  const { server } = createDashboard(file);
  server.listen(port, "127.0.0.1", () => console.log(`cline-mcp dashboard (read-only) on http://127.0.0.1:${server.address().port}/`));
}
