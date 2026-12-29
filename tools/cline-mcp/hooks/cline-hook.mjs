#!/usr/bin/env node
// Cline hook entry point. Cline runs this through a one-line shim named after the hook event
// (TaskStart, PostToolUse, ...). It never blocks: any failure prints `{}` and exits 0, because
// Cline treats a failing or slow hook as a non-event.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..");
const cfgFile = process.env.CLINE_MCP_HOOK_CONFIG ?? path.join(here, "config.json");

export function loadConfig(file = cfgFile) {
  try { return JSON.parse(fs.readFileSync(file, "utf8")); } catch { return { projects: [], mode: "observe" }; }
}

export function underProject(roots, projects) {
  return (roots ?? []).some((r) => projects.some((p) => r === p || r.startsWith(p + path.sep)));
}

const clip = (v, n) => { const s = typeof v === "string" ? v : JSON.stringify(v ?? null); return s.length > n ? s.slice(0, n) + "…" : s; };

export function summarise(evt) {
  const out = { at: Date.now(), hookName: evt.hookName, taskId: evt.taskId, workspaceRoots: evt.workspaceRoots, iteration: evt.iteration };
  const call = evt.tool_call ?? evt.preToolUse ?? evt.postToolUse;
  if (call) out.tool = { name: call.name ?? call.toolName, input: clip(call.input ?? call.parameters, 2000) };
  if (evt.postToolUse) { out.success = evt.postToolUse.success; out.executionTimeMs = evt.postToolUse.executionTimeMs; }
  if (evt.userPromptSubmit) out.prompt = clip(evt.userPromptSubmit.prompt, 300);
  if (evt.reason) out.reason = clip(evt.reason, 200);
  if (evt.error) out.error = clip(evt.error.message, 300);
  out.clineVersion = evt.clineVersion;
  return out;
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

async function main() {
  const cfg = loadConfig();
  let decision = {};
  try {
    const evt = JSON.parse(await readStdin());
    const seen = cfg.seen ?? path.join(root, "data", "hook-seen.jsonl");
    fs.mkdirSync(path.dirname(seen), { recursive: true });
    fs.appendFileSync(seen, JSON.stringify({ at: Date.now(), hookName: evt.hookName, taskId: evt.taskId, workspaceRoots: evt.workspaceRoots }) + "\n");
    if (underProject(evt.workspaceRoots, cfg.projects ?? [])) {
      const logFile = cfg.log ?? path.join(root, "data", "hook-events.jsonl");
      fs.mkdirSync(path.dirname(logFile), { recursive: true });
      fs.appendFileSync(logFile, JSON.stringify(summarise(evt)) + "\n");
      if (cfg.decide) {
        const mod = await import(path.resolve(root, cfg.decide));
        decision = mod.decide(evt, cfg) ?? {};
      }
    }
  } catch { decision = {}; }
  process.stdout.write(JSON.stringify(decision));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) await main();
