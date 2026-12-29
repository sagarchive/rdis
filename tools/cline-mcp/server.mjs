#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { openDb } from "./src/db.mjs";
import { Store } from "./src/store.mjs";
import { makeTools } from "./src/tools.mjs";
import { createHandler, serveStdio } from "./src/mcp.mjs";
import { projectKey } from "./src/security.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const dbFile = process.env.CLINE_MCP_DB ?? path.join(here, "data", "cline-mcp.db");
const store = new Store(openDb(dbFile));
const defaultProject = projectKey(process.cwd());
const tools = makeTools({ store, defaultProject });
store.reap();
await serveStdio(createHandler(tools));
