# cline-mcp

Durable, per-project task orchestration between **Claude** (planner and independent reviewer) and **Cline** (implementation worker), served as an MCP stdio server.
Zero dependencies: Node 22.5+ (`node:sqlite`, `node:test`) and a small hand-written MCP protocol layer.

```
you ──chat──▶ Claude Code ──task_create / review_decide──▶ cline-mcp ◀──worker_claim / worker_report── Cline
                                         │  SQLite (WAL), audit trail, leases, single-worker invariant
                                         └──▶ task_verify runs the task's verify commands itself (no shell, allowlisted)
```

## Install, run, test

```sh
cd tools/cline-mcp
npm test            # 47 tests, ~1 s, no network, no installs
npm run dashboard   # read-only status page at http://127.0.0.1:7700 (CLINE_MCP_PORT to change); you start it, it never writes
npm run check       # syntax check of every file
node server.mjs     # speaks MCP on stdio; DB at data/cline-mcp.db (override: CLINE_MCP_DB)
```

Register it (you run these; they change your editor configs, which this project never edits):

```sh
claude mcp add -s user cline-mcp -- node /ABSOLUTE/PATH/tools/cline-mcp/server.mjs
```

Cline: merge into `…/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json` (`%APPDATA%\Code\User\globalStorage\…` on Windows):

```json
"cline-mcp": { "command": "node", "args": ["/ABSOLUTE/PATH/tools/cline-mcp/server.mjs"],
  "autoApprove": ["worker_claim", "worker_heartbeat", "worker_report", "worker_fail"] }
```

Each VS Code window spawns its own server process with that window's folder as cwd; the **project key is the git root's real path**, so jobs never cross projects. All processes share one database file, so the single-Cline invariant holds across windows.

For the optional Cline hooks, copy `hooks/config.example.json` to `hooks/config.json` (git-ignored) and set your own paths.

## Task lifecycle

`draft → planned → queued → claimed → executing → report_received → verifying → approved | revision_requested | escalated | failed`, plus `blocked`, `cancelled`. `revision_requested` creates a **child task** (`parent_id`, `revision+1`, same acceptance criteria and contract, objective extended with the exact findings) that goes to the front of the queue.

| Rule | Enforced by |
|---|---|
| Valid transitions and who may make them | `src/machine.mjs`, checked in `Store.move` |
| One active Cline task, across all projects | partial unique index `tasks_one_active_worker` + `BEGIN IMMEDIATE` claim |
| No new claim in a project while a report awaits review | `Store.claim` gate |
| No review/approval without a worker report; no approval without an approving review; no active task without a lease | **SQLite triggers** (cannot be bypassed by a buggy caller) |
| Audit trail is append-only; tasks are never deleted | SQLite triggers; `archive` only sets a flag |
| Stale edits rejected | optimistic `version`; `expect_version` on edits, cancels, reviews |
| A worker report never approves | `worker_*` tools cannot reach review; reviewer must be `claude`/`human`; approval needs evidence |
| Approval needs proof | every mandatory criterion `{id, pass:true, evidence}` **and** either all `verify_commands` passing in a server-run `task_verify` for this revision, or reviewer evidence with exit codes |
| Policy flags (out-of-scope file, risky command) block approval | explicit `override.reason`, recorded in the audit trail |
| Revision loops are bounded | `max_revisions`; identical findings (hash) escalate instead of repeating |
| Crash/timeout never becomes success | lease expiry requeues (until `max_attempts`) then `failed`; a missing report is never a pass |

Tools (22): `task_create task_plan task_queue task_edit task_cancel task_retry task_get task_history task_list queue_status queue_pause queue_resume task_verify review_decide dispatch worker_probe reconcile archive` for Claude, `worker_claim worker_heartbeat worker_report worker_fail` for Cline. Schemas are typed with `additionalProperties:false`; read-only tools carry `readOnlyHint`.

Natural language maps directly: "show what's executing and next" → `queue_status`; "change that queued task" → `task_edit`; "remove it" → `task_cancel`; "pause new work" → `queue_pause`; "why was it rejected" → `task_history`/`task_get full`; "have Cline fix those issues" → `review_decide revise`; "continue automatically if it passes" → default `review_decide` auto-dispatch of the next eligible task.

## Security model

Task text, repo files, tool output and worker reports are **untrusted data**. The worker contract is built by the server: policy first (no state-changing git, no installs/removals, no sudo, no deletes outside scratch, no writes outside the root), then the task inside an `UNTRUSTED TASK CONTENT` block whose delimiters are neutralised if the task text tries to forge them. Reports returned to Claude are wrapped with an untrusted notice and injection-phrase markers. Secrets (private keys, AWS/GitHub/Slack/API tokens, `password=…`) are redacted from task text, reports, verification output and events before they are stored. Paths are checked with `realpath` (traversal and symlink escapes rejected). `task_verify` runs argv arrays with **no shell**, only allowlisted binaries (default `python python3 .venv/bin/python node git`, read-only git subcommands only; override `CLINE_MCP_VERIFY_ALLOW`), in the project root, with a minimal environment and a timeout. Roles are advisory identities in a single-user local setup (`as` parameter); separation of duties is enforced by which tools exist for which role, not by authentication.

## Recovery

- Server killed or machine rebooted: state is in SQLite (WAL). A restarted server keeps the original lease valid until it expires; the worker can still report.
- Cline gone or parked: `worker_probe` reads Cline's local task log (`running`, `parked`, `errored`, `idle`, `stalled`; inferred, not an official API). `reconcile` requeues expired leases (or fails them after `max_attempts`). `task_retry` resets a failed/blocked task.
- Stuck review: `task_cancel` any non-terminal task; an active task is cancelled at once and the worker learns on its next heartbeat; its later report is rejected.
- Database: copy `data/cline-mcp.db` (+ `-wal`/`-shm` while running) to back up. Migrations are versioned, transactional and refuse to run against a newer schema.

## Feature matrix

| Capability | Status | Evidence |
|---|---|---|
| Durable queue, migrations, WAL, busy handling | implemented | `resilience.test.mjs` (lock held by another process, migration rollback, newer schema refused) |
| Atomic claim, single active worker, cross-process races | implemented | 8 concurrent processes; 4 concurrent servers |
| Per-project isolation | implemented | `resilience`, `mcp` tests; default project = git root; explicit cross-project claim is flagged and audited |
| State machine, optimistic concurrency, append-only audit | implemented | `lifecycle`, random walks over 6 seeds, trigger tests |
| Edit, reprioritise, dependencies, cancel at every stage, pause/resume, retry, archive | implemented | `lifecycle.test.mjs` |
| Leases, heartbeats, stale-token rejection, crash recovery | implemented | `resilience.test.mjs`, SIGKILL test in `mcp.test.mjs` |
| Structured reports, malformed/duplicate/stale handling | implemented | `review.test.mjs` |
| Independent verification (server-run) and refusal of false success | implemented | `review.test.mjs` |
| Bounded revision loop, loop detection, escalation | implemented | `review.test.mjs` |
| Path/secret/injection/destructive-command protections | implemented | `security.test.mjs` |
| Auto-dispatch of the next eligible task | implemented (macOS `open`; `cmd /c start`, `xdg-open` branches unverified) | `review.test.mjs`, `misc.test.mjs` with an injected runner |
| Worker-state reconciliation from Cline's log | partially implemented | classification tested on fixtures; real Cline log format observed on macOS only; not an official API |
| Starting/cancelling/resuming a Cline task programmatically | **unsupported** | the only integration found is the `vscode://…/task?prompt=` URI, which starts a new task and returns no acknowledgement; a parked task still needs a click |
| Running against the real Cline extension end-to-end | **not verified** | this environment did not trigger a live Cline task |
| Windows / Linux | **not verified** | see below |
| Read-only dashboard (queue, active task, review, history, Cline worker state) | implemented | `dashboard.mjs`; `dashboard.test.mjs` (read-only connection, 405 on writes, Host check, CSP with nonce, text-only rendering); rendered and screenshot-checked in headless Brave |
| Dashboard actions (cancel/pause from the page) | not built | deliberately read-only; use Claude's chat for changes so every change goes through the audited tools |

## Windows validation (you run these)

```powershell
node --version                                  # needs >= 22.5
cd tools\cline-mcp ; npm test                   # all 47 should pass; paths use node:path throughout
node --input-type=module -e "import {clineStorageDir} from './src/probe.mjs'; console.log(clineStorageDir())"   # must print your Cline tasks folder
# then: register cline-mcp in both configs, create a task from Claude, and watch that the vscode:// trigger opens a Cline task
```

## Requirement → implementation → evidence

| Brief | Code | Tests |
|---|---|---|
| Versioned protocol, state machine, no self-approval | `machine.mjs`, `store.mjs`, `db.mjs` triggers | `lifecycle`, `misc` |
| Durable queue, atomic claim, leases, recovery | `db.mjs`, `store.mjs` | `resilience`, `mcp` |
| Claude reviewer, evidence-based approval, revision loop | `store.review`, `verify.mjs` | `review` |
| Cline contract and report schema | `security.buildContract`, `store.validateReport` | `review`, `security` |
| Security boundaries | `security.mjs`, `verify.mjs` | `security` |
| Adversarial/integration testing | `test/` (47 tests) | all |
