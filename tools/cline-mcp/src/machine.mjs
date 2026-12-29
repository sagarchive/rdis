export const STATES = ["draft", "planned", "queued", "claimed", "executing", "report_received", "verifying",
  "revision_requested", "approved", "blocked", "failed", "cancelled", "escalated"];

export const TERMINAL = new Set(["approved", "revision_requested", "cancelled"]);
export const WORKER_BUSY = new Set(["claimed", "executing"]);
export const REVIEW_PENDING = new Set(["report_received", "verifying"]);

// from -> { to: [actors allowed] }
const T = {
  draft: { planned: ["claude", "human"], cancelled: ["claude", "human"] },
  planned: { queued: ["claude", "human"], draft: ["claude", "human"], cancelled: ["claude", "human"] },
  queued: { claimed: ["cline", "system"], cancelled: ["claude", "human"], planned: ["claude", "human"], blocked: ["claude", "system"] },
  claimed: { executing: ["cline"], queued: ["system", "claude", "human"], failed: ["system", "cline"], blocked: ["cline", "system", "claude"],
    cancelled: ["claude", "human"], report_received: ["cline"] },
  executing: { report_received: ["cline"], queued: ["system", "claude", "human"], failed: ["system", "cline"], blocked: ["cline", "system", "claude"],
    cancelled: ["claude", "human"] },
  report_received: { verifying: ["claude", "human"], cancelled: ["claude", "human"] },
  verifying: { approved: ["claude", "human"], revision_requested: ["claude", "human"], escalated: ["claude", "system"],
    failed: ["claude", "system"], cancelled: ["claude", "human"] },
  escalated: { queued: ["human"], approved: ["human"], cancelled: ["claude", "human"] },
  blocked: { queued: ["claude", "human"], cancelled: ["claude", "human"] },
  failed: { queued: ["claude", "human"], cancelled: ["claude", "human"] },
  approved: {}, revision_requested: {}, cancelled: {},
};

export function allowed(from, to, actor) {
  const row = T[from];
  return !!row && Array.isArray(row[to]) && row[to].includes(actor);
}

export function nextStates(from) {
  return Object.keys(T[from] || {});
}

export class TransitionError extends Error {
  constructor(msg, code = "invalid_transition") { super(msg); this.code = code; }
}
