import { useCallback, useEffect, useReducer, useRef, useState } from "react";

import {
  describeError,
  HttpError,
  serverNow,
  type Api,
  type Approval,
  type Decision,
  type DrillChange,
  type DrillScore,
} from "./api";
import { plural } from "./format";
import { isOpen, queueReducer, type Entry } from "./queue";
import { usePoll, type PollState } from "./usePoll";

const PENDING_POLL_MS = 2_000;
const RECENT_POLL_MS = 10_000;
const ANNOUNCE_EVERY_MS = 10_000;
/** The most the API returns at once. */
export const PENDING_LIMIT = 100;
const ENDED = ["approved", "denied", "expired", "withdrawn"] as const;
/** For each way to end, so that many of one kind cannot push out the others. */
const RECENT_LIMIT = 25;

export interface DrillResult extends DrillChange {
  caught: boolean;
}

export interface ApprovalsState extends PollState {
  entries: Entry[];
  /** Requests that ended, newest first. Null until loaded. */
  recent: Approval[] | null;
  recentProblem: string | null;
  /** Null until loaded. */
  drillScore: DrillScore | null;
  /** The last drill that was answered on this page. */
  lastDrill: DrillResult | null;
  /** How many requests can still be decided. */
  waiting: number;
  now: number;
  announcement: string;
  decide: (id: string, decision: Decision) => Promise<void>;
  clearFinished: () => void;
}

export function useApprovals(api: Api): ApprovalsState {
  const [entries, dispatch] = useReducer(queueReducer, []);
  const [recent, setRecent] = useState<Approval[] | null>(null);
  const [drillScore, setDrillScore] = useState<DrillScore | null>(null);
  const [lastDrill, setLastDrill] = useState<DrillResult | null>(null);
  const now = useServerClock();
  const inFlight = useRef(new Set<string>());

  const loadPending = useCallback(
    (signal: AbortSignal) => api.approvals({ status: "pending", limit: PENDING_LIMIT }, signal),
    [api],
  );
  const applyPending = useCallback((pending: Approval[]) => {
    dispatch({ type: "polled", pending, now: serverNow(), hidden: document.hidden });
  }, []);
  const {
    updatedAt,
    problem,
    refresh: refreshPending,
  } = usePoll(loadPending, applyPending, PENDING_POLL_MS);

  const loadRecent = useCallback(
    (signal: AbortSignal) =>
      Promise.all(
        ENDED.map((status) => api.approvals({ status, limit: RECENT_LIMIT }, signal)),
      ),
    [api],
  );
  const applyRecent = useCallback((lists: Approval[][]) => {
    setRecent(lists.flat().sort((a, b) => Date.parse(endTime(b)) - Date.parse(endTime(a))));
  }, []);
  const {
    problem: recentProblem,
    refresh: refreshRecent,
  } = usePoll(loadRecent, applyRecent, RECENT_POLL_MS);

  const loadScore = useCallback((signal: AbortSignal) => api.drillScore(signal), [api]);
  const { refresh: refreshScore } = usePoll(loadScore, setDrillScore, RECENT_POLL_MS);

  // When a request leaves the queue, look up how it ended straight away.
  const finished = entries.filter((entry) => entry.outcome !== null).length;
  useEffect(() => {
    if (finished === 0) return;
    refreshRecent();
    refreshScore();
  }, [finished, refreshRecent, refreshScore]);

  const decide = useCallback(
    async (id: string, decision: Decision): Promise<void> => {
      // State updates are too late to stop a second click in the same frame.
      if (inFlight.current.has(id)) return;
      inFlight.current.add(id);
      dispatch({ type: "sending", id, decision });
      try {
        const { status, drill, drill_change: change } = await api.decide(id, decision);
        if (change) setLastDrill({ ...change, caught: drill === "caught" });
        const outcome = status === "pending" ? "gone" : status;
        dispatch({ type: "finished", id, outcome, drill, now: serverNow() });
        // After a missed drill, each decision changes when the others can be approved.
        refreshPending();
      } catch (error) {
        const status = error instanceof HttpError ? error.status : null;
        if (status === 409 || status === 404) {
          const outcome = status === 409 ? "conflict" : "missing";
          dispatch({ type: "finished", id, outcome, now: serverNow() });
        } else if (status === 429) {
          const text = "Not approved yet. Read the request first, then try again.";
          dispatch({ type: "failed", id, problem: text, unconfirmed: false });
          refreshPending();
        } else {
          const text = `${describeError(error)} Decision not confirmed. Try again.`;
          dispatch({ type: "failed", id, problem: text, unconfirmed: true });
        }
      } finally {
        inFlight.current.delete(id);
      }
    },
    [api, refreshPending],
  );

  const clearFinished = useCallback(() => {
    dispatch({ type: "clear", now: serverNow() });
  }, []);

  return {
    entries,
    recent,
    recentProblem,
    drillScore,
    lastDrill,
    updatedAt,
    problem,
    waiting: entries.filter((entry) => isOpen(entry, now)).length,
    now,
    announcement: useAnnouncement(entries, updatedAt !== null),
    decide,
    clearFinished,
  };
}

/**
 * When a request ended. The server does not say when one was withdrawn, so that
 * falls back to when it was made.
 */
export function endTime(item: Approval): string {
  return item.decided_at ?? (item.status === "withdrawn" ? item.created_at : item.expires_at);
}

/** Server time, refreshed often enough for a seconds countdown. */
function useServerClock(): number {
  const [now, setNow] = useState(serverNow);
  useEffect(() => {
    const timer = setInterval(() => {
      setNow(serverNow());
    }, 500);
    return () => {
      clearInterval(timer);
    };
  }, []);
  return now;
}

/** Announces new requests in batches, so a busy queue does not talk constantly. */
function useAnnouncement(entries: Entry[], loaded: boolean): string {
  const [announcement, setAnnouncement] = useState("");
  const seen = useRef<Set<string> | null>(null);
  const unannounced = useRef(0);

  useEffect(() => {
    if (!loaded) return;
    const ids = entries.map((entry) => entry.approval.id);
    const before = seen.current;
    seen.current = new Set(ids);
    // The first load is not news.
    if (before !== null) unannounced.current += ids.filter((id) => !before.has(id)).length;
  }, [entries, loaded]);

  useEffect(() => {
    let quietUntil = 0;
    const timer = setInterval(() => {
      if (unannounced.current === 0) {
        // Cleared so that the same words are announced again next time.
        if (Date.now() >= quietUntil) setAnnouncement("");
        return;
      }
      if (Date.now() < quietUntil) return;
      setAnnouncement(`${plural(unannounced.current, "new approval request")}.`);
      unannounced.current = 0;
      quietUntil = Date.now() + ANNOUNCE_EVERY_MS;
    }, 500);
    return () => {
      clearInterval(timer);
    };
  }, []);

  return announcement;
}
