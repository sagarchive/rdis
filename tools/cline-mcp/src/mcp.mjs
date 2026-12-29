import readline from "node:readline";
import { toolList, validateArgs } from "./tools.mjs";

const PROTOCOL = "2024-11-05";

export function createHandler(tools, info = { name: "cline-mcp", version: "1.0.0" }) {
  const byName = new Map(tools.map((t) => [t.name, t]));
  const list = toolList(tools);
  return async function handle(msg) {
    const { id, method, params } = msg;
    const reply = (result) => ({ jsonrpc: "2.0", id, result });
    const fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });
    if (id === undefined || id === null) return null;
    switch (method) {
      case "initialize":
        return reply({ protocolVersion: params?.protocolVersion ?? PROTOCOL, capabilities: { tools: {} }, serverInfo: info });
      case "ping":
        return reply({});
      case "tools/list":
        return reply({ tools: list });
      case "tools/call": {
        const tool = byName.get(params?.name);
        if (!tool) return fail(-32602, `unknown tool ${params?.name}`);
        try {
          const args = validateArgs(tool, params.arguments);
          const out = await tool.run(args);
          return reply({ content: [{ type: "text", text: JSON.stringify(out) }] });
        } catch (e) {
          return reply({ isError: true, content: [{ type: "text", text: JSON.stringify({ error: e.message, code: e.code ?? "error" }) }] });
        }
      }
      default:
        return fail(-32601, `method not found: ${method}`);
    }
  };
}

export function serveStdio(handle, input = process.stdin, output = process.stdout) {
  const rl = readline.createInterface({ input });
  let chain = Promise.resolve();
  rl.on("line", (line) => {
    if (!line.trim()) return;
    chain = chain.then(async () => {
      let msg;
      try { msg = JSON.parse(line); } catch {
        output.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } }) + "\n");
        return;
      }
      const res = await handle(msg);
      if (res) output.write(JSON.stringify(res) + "\n");
    });
  });
  return new Promise((resolve) => rl.on("close", () => chain.then(resolve)));
}
