// Delivers a pending master message into a running Cline task through the hook's contextModification.
// The message is read from data/inject.json ({"text": "...", "after": "run_commands"}) and delivered once.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));

export function injectFile() {
  return process.env.CLINE_MCP_INJECT_FILE ?? path.join(here, "..", "data", "inject.json");
}

export function decide(evt) {
  if (evt.hookName !== "PostToolUse") return {};
  const file = injectFile();
  let msg;
  try { msg = JSON.parse(fs.readFileSync(file, "utf8")); } catch { return {}; }
  const tool = evt.postToolUse?.toolName ?? evt.tool_call?.name;
  if (!msg?.text || (msg.after && msg.after !== tool)) return {};
  try { fs.renameSync(file, `${file}.delivered-${Date.now()}`); } catch { return {}; }
  return { contextModification: String(msg.text).slice(0, 4000) };
}
