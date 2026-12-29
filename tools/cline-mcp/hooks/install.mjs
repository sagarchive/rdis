#!/usr/bin/env node
// Install or remove the Cline hook shims. Usage: node hooks/install.mjs install|uninstall|status
// Shims live in <Documents>/Cline/Hooks (global to every Cline task); the hook script itself only
// records events for projects listed in hooks/config.json and never blocks.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const MARK = "# managed by cline-mcp";
export const EVENTS = ["TaskStart", "TaskResume", "TaskCancel", "TaskComplete", "PreToolUse", "PostToolUse", "UserPromptSubmit", "PreCompact"];

export function hooksDir() {
  return process.env.CLINE_HOOKS_DIR ?? path.join(os.homedir(), "Documents", "Cline", "Hooks");
}

export function shim(nodePath = process.execPath, script = path.join(here, "cline-hook.mjs")) {
  return `#!/bin/sh\n${MARK}\nexec "${nodePath}" "${script}"\n`;
}

export function install(dir = hooksDir()) {
  fs.mkdirSync(dir, { recursive: true });
  const done = [];
  for (const name of EVENTS) {
    const f = path.join(dir, name);
    if (fs.existsSync(f) && !fs.readFileSync(f, "utf8").includes(MARK)) throw new Error(`${f} exists and is not ours; refusing to overwrite`);
    fs.writeFileSync(f, shim(), { mode: 0o755 });
    done.push(f);
  }
  return done;
}

export function uninstall(dir = hooksDir()) {
  const removed = [];
  for (const name of EVENTS) {
    const f = path.join(dir, name);
    if (fs.existsSync(f) && fs.readFileSync(f, "utf8").includes(MARK)) { fs.unlinkSync(f); removed.push(f); }
  }
  return removed;
}

export function status(dir = hooksDir()) {
  return EVENTS.map((n) => ({ hook: n, installed: fs.existsSync(path.join(dir, n)) && fs.readFileSync(path.join(dir, n), "utf8").includes(MARK) }));
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const cmd = process.argv[2] ?? "status";
  const out = cmd === "install" ? install() : cmd === "uninstall" ? uninstall() : status();
  console.log(JSON.stringify(out, null, 1));
}
