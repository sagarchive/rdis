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

export function dispatchToCline(projectKey, { runner = execFile, platform = process.platform, env = process.env } = {}) {
  if (env.CLINE_MCP_TRIGGER === "off") return Promise.resolve({ sent: false, reason: "trigger disabled (CLINE_MCP_TRIGGER=off)" });
  const uri = `vscode://saoudrizwan.claude-dev/task?prompt=${encodeURIComponent(triggerPrompt(projectKey))}`;
  const [cmd, args] = triggerCommand(uri, platform);
  return new Promise((resolve) => {
    runner(cmd, args, { timeout: 10000 }, (err) => {
      resolve(err ? { sent: false, reason: `trigger command failed: ${err.message}` }
        : { sent: true, note: "URI handed to the OS; this does not confirm Cline started. Check worker_probe and the claim." });
    });
  });
}
