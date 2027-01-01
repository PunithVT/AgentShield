import type { Approval, Decision, DrillState } from "./api";

/**
 * How a request left the queue. "gone" means the server stopped listing it as
 * pending; "conflict" means our decision came too late.
 */
export type Outcome =
  | "approved"
  | "denied"
  | "expired"
  | "withdrawn"
  | "gone"
  | "conflict"
  | "missing";

export interface Entry {
  approval: Approval;
  sending: Decision | null;
  problem: string | null;
  /** Every decision that was sent, including any whose answer was lost. */
  sent: Decision[];
  /** Whether an answer was lost, so that the server may have used a decision. */
  unconfirmed: boolean;
  outcome: Outcome | null;
  /** Set if our decision showed that the request was a drill. */
  drill: DrillState | null;
  finishedAt: number | null;
}

export type QueueAction =
  | { type: "polled"; pending: Approval[]; now: number; hidden: boolean }
  | { type: "sending"; id: string; decision: Decision }
  | { type: "failed"; id: string; problem: string; unconfirmed: boolean }
  | { type: "finished"; id: string; outcome: Outcome; drill?: DrillState | null; now: number }
  | { type: "clear"; now: number };

const KEEP_FINISHED_MS = 60_000;

export function isExpired(approval: Approval, now: number): boolean {
  return Date.parse(approval.expires_at) <= now;
}

export function isOpen(entry: Entry, now: number): boolean {
  return entry.outcome === null && !isExpired(entry.approval, now);
}

/**
 * The approval queue as shown on screen.
 *
 * Finished requests keep their place and new ones go to the end. Otherwise the
 * buttons of one request could slide under a pointer aimed at another.
 */
export function queueReducer(entries: Entry[], action: QueueAction): Entry[] {
  switch (action.type) {
    case "polled":
      return tidy(merge(entries, action.pending, action.now), action.now, action.hidden);
    case "sending":
      return entries.map((entry) =>
        entry.approval.id === action.id
          ? {
              ...entry,
              sending: action.decision,
              sent: [...entry.sent, action.decision],
              problem: null,
            }
          : entry,
      );
    case "failed":
      return update(entries, action.id, {
        sending: null,
        problem: action.problem,
        ...(action.unconfirmed && { unconfirmed: true }),
      });
    case "finished":
      return update(entries, action.id, {
        sending: null,
        problem: null,
        outcome: action.outcome,
        drill: action.drill ?? null,
        finishedAt: action.now,
      });
    case "clear":
      return entries.filter((entry) => entry.sending !== null || isOpen(entry, action.now));
  }
}

function update(entries: Entry[], id: string, change: Partial<Entry>): Entry[] {
  return entries.map((entry) => (entry.approval.id === id ? { ...entry, ...change } : entry));
}

function merge(entries: Entry[], pending: Approval[], now: number): Entry[] {
  const listed = new Map(pending.map((approval) => [approval.id, approval]));
  const known = new Set(entries.map((entry) => entry.approval.id));
  const kept = entries.map((entry): Entry => {
    if (entry.outcome !== null || entry.sending !== null) return entry;
    const latest = listed.get(entry.approval.id);
    if (latest !== undefined) return { ...entry, approval: latest };
    const outcome = isExpired(entry.approval, now) ? "expired" : "gone";
    return { ...entry, problem: null, outcome, finishedAt: now };
  });
  const added = pending
    // Without this, a request cleared after expiring here could return before
    // the server drops it.
    .filter((approval) => !known.has(approval.id) && !isExpired(approval, now))
    .map(
      (approval): Entry => ({
        approval,
        sending: null,
        problem: null,
        sent: [],
        unconfirmed: false,
        outcome: null,
        drill: null,
        finishedAt: null,
      }),
    );
  return [...kept, ...added];
}

/** Drops old finished requests, but only where that cannot move a live button. */
function tidy(entries: Entry[], now: number, hidden: boolean): Entry[] {
  const lastLive = entries.findLastIndex((entry) => entry.outcome === null);
  return entries.filter(
    (entry, index) =>
      entry.finishedAt === null ||
      now - entry.finishedAt < KEEP_FINISHED_MS ||
      (!hidden && index < lastLive),
  );
}
