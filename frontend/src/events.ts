import type { AuditEvent, EventPage } from "./api";

export interface EventLog {
  /** Newest first, without duplicates. */
  items: AuditEvent[];
  /** Where "Load older" continues, or null at the start of the log. */
  nextBefore: number | null;
  /** How many rows polls may keep. "Load older" raises it, so its rows stay. */
  limit: number;
}

/** Rows kept on the page before new events push out old ones. */
export const MAX_ROWS = 2_000;

export const EMPTY_LOG: EventLog = { items: [], nextBefore: null, limit: MAX_ROWS };

export function mergeEvents(a: AuditEvent[], b: AuditEvent[]): AuditEvent[] {
  const byId = new Map([...a, ...b].map((event) => [event.id, event]));
  return [...byId.values()].sort((x, y) => y.id - x.id);
}

/**
 * Loads the newest page, then keeps going back until it meets `knownId` or has
 * as many events as the page keeps.
 *
 * The result is used only when complete. A failure part-way therefore leaves the
 * log unchanged instead of leaving a gap in it.
 */
export async function loadNewest(
  fetchPage: (before?: number) => Promise<EventPage>,
  knownId: number | null,
): Promise<EventPage> {
  const first = await fetchPage();
  const items = [...first.items];
  let next = first.next_before;
  while (knownId !== null && next !== null && next > knownId && items.length < MAX_ROWS) {
    const page = await fetchPage(next);
    items.push(...page.items);
    if (page.next_before !== null && page.next_before >= next) break;
    next = page.next_before;
  }
  return { items, next_before: next };
}

/** `keepAll` is for while older events load, since those continue at the current end. */
export function addNewest(log: EventLog, page: EventPage, keepAll = false): EventLog {
  const newest = log.items[0]?.id;
  if (newest === undefined || (page.next_before !== null && page.next_before > newest)) {
    // Too much happened to reach the known events, so joining them would hide a gap.
    return { ...EMPTY_LOG, items: page.items, nextBefore: page.next_before };
  }
  const items = mergeEvents(page.items, log.items);
  // Polls otherwise only extend the top of the list. The bottom belongs to "Load older".
  if (keepAll || items.length <= log.limit) return { ...log, items };
  const kept = items.slice(0, log.limit);
  return { ...log, items: kept, nextBefore: kept.at(-1)?.id ?? null };
}

/** Adds the page before `before`, unless the list no longer ends there. */
export function addOlder(log: EventLog, page: EventPage, before: number): EventLog {
  if (before !== log.nextBefore) return log;
  const items = mergeEvents(log.items, page.items);
  return { items, nextBefore: page.next_before, limit: Math.max(log.limit, items.length) };
}
