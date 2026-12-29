import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export function clineStorageDir(env = process.env, platform = process.platform) {
  if (env.CLINE_STORAGE_DIR) return env.CLINE_STORAGE_DIR;
  const rel = ["Code", "User", "globalStorage", "saoudrizwan.claude-dev", "tasks"];
  if (platform === "darwin") return path.join(os.homedir(), "Library", "Application Support", ...rel);
  if (platform === "win32") return path.join(env.APPDATA ?? path.join(os.homedir(), "AppData", "Roaming"), ...rel);
  return path.join(env.XDG_CONFIG_HOME ?? path.join(os.homedir(), ".config"), ...rel);
}

export function probeCline({ dir = clineStorageDir(), now = Date.now(), freshMs = 120000 } = {}) {
  let newest = null;
  try {
    for (const name of fs.readdirSync(dir)) {
      const f = path.join(dir, name, "ui_messages.json");
      if (!fs.existsSync(f)) continue;
      const m = fs.statSync(f).mtimeMs;
      if (!newest || m > newest.mtime) newest = { file: f, mtime: m, task: name };
    }
  } catch {
    return { state: "unknown", reason: "cline task storage not readable", dir };
  }
  if (!newest) return { state: "unknown", reason: "no cline tasks found", dir };
  let last = null;
  try {
    const msgs = JSON.parse(fs.readFileSync(newest.file, "utf8"));
    last = msgs.at(-1) ?? null;
  } catch {
    return { state: "unknown", reason: "latest cline task log unreadable", task: newest.task };
  }
  const kind = last ? `${last.type}/${last.ask ?? last.say ?? ""}` : "";
  const ageMs = now - newest.mtime;
  let state = "unknown";
  if (/^ask\/(resume_task|resume_completed_task)$/.test(kind)) state = "parked";
  else if (/^say\/error/.test(kind)) state = "errored";
  else if (/^ask\/completion_result$/.test(kind)) state = "idle";
  else if (ageMs < freshMs) state = "running";
  else state = "stalled";
  return { state, last_event: kind, last_activity_age_s: Math.round(ageMs / 1000), task: newest.task,
    note: "inferred from Cline's local task log; not an authoritative worker API" };
}
