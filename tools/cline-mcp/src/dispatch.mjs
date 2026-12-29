import { execFile } from "node:child_process";

export function triggerCommand(uri, platform = process.platform) {
  if (platform === "darwin") return ["open", [uri]];
  if (platform === "win32") return ["cmd", ["/c", "start", "", uri]];
  return ["xdg-open", [uri]];
}

export function triggerPrompt(projectKey, serverName = "cline-mcp") {
  return `A task is waiting on ${serverName} for project "${projectKey}". Call worker_claim with project_key="${projectKey}". ` +
    `Follow the returned contract exactly, call worker_heartbeat while working, and finish with worker_report. ` +
    `If worker_claim returns no task, stop and say so.`;
}

// The vscode:// link names no workspace, so the OS hands it to whichever editor window is active.
// Bringing this project's own window to the front first makes that window's Cline take the task.
export function focusProject(projectKey, { platform = process.platform, env = process.env, runner = execFile } = {}) {
  if (platform !== "darwin" || env.CLINE_MCP_FOCUS === "off") return Promise.resolve();
  const app = env.CLINE_MCP_EDITOR_APP || "Visual Studio Code";
  return new Promise((resolve) => runner("open", ["-a", app, projectKey], { timeout: 10000 }, () => setTimeout(resolve, 1500)));
}

export async function dispatchToCline(projectKey, { runner = execFile, platform = process.platform, env = process.env, focus } = {}) {
  if (env.CLINE_MCP_TRIGGER === "off") return { sent: false, reason: "trigger disabled (CLINE_MCP_TRIGGER=off)" };
  await (focus ?? (runner === execFile ? focusProject : () => {}))(projectKey, { platform, env });
  const uri = `vscode://saoudrizwan.claude-dev/task?prompt=${encodeURIComponent(triggerPrompt(projectKey))}`;
  const [cmd, args] = triggerCommand(uri, platform);
  return new Promise((resolve) => {
    runner(cmd, args, { timeout: 10000 }, (err) => {
      resolve(err ? { sent: false, reason: `trigger command failed: ${err.message}` }
        : { sent: true, note: "URI handed to the OS; this does not confirm Cline started. Check worker_probe and the claim." });
    });
  });
}
