import { useCallback, useEffect, useRef, useState } from "react";

import { describeError, type Api, type StopState } from "./api";
import { usePoll } from "./usePoll";

const STOP_POLL_MS = 2_000;
/** After this long without an answer, the state on screen may be wrong. */
const OLD_AFTER_MS = 5_000;

interface Failure {
  wanted: boolean;
  message: string;
}

export interface StopControl {
  /** Null until loaded. */
  state: StopState | null;
  /** The server has not confirmed the state recently. */
  uncertain: boolean;
  /** What the request being sent asks for, or null. */
  sending: "stop" | "restart" | null;
  /** The last press, if it may not have worked. */
  failure: Failure | null;
  stop: () => void;
  restart: () => void;
}

export function useStop(api: Api): StopControl {
  const [state, setState] = useState<StopState | null>(null);
  const [sending, setSending] = useState<"stop" | "restart" | null>(null);
  const [failure, setFailure] = useState<Failure | null>(null);
  /** The newest press. An answer to an older one is ignored. */
  const press = useRef(0);
  const pending = useRef<{ wanted: boolean } | null>(null);
  /** Settles when no restart is on its way to the server. Null if there is none. */
  const restarts = useRef<Promise<unknown> | null>(null);

  const load = useCallback((signal: AbortSignal) => api.stopState(signal), [api]);
  const apply = useCallback((next: StopState) => {
    setState(next);
    // The press did work, and only its answer was lost.
    if (pending.current === null) {
      setFailure((last) => (last?.wanted === next.stopped ? null : last));
    }
  }, []);
  const { updatedAt, problem, refresh } = usePoll(load, apply, STOP_POLL_MS);
  const old = useIsOld(updatedAt);

  const send = useCallback(
    async (wanted: boolean): Promise<void> => {
      const earlier = pending.current;
      // A stop may overtake a restart, but never the other way round.
      if (earlier !== null && (earlier.wanted || !wanted)) return;
      const own = ++press.current;
      const isNewest = (): boolean => press.current === own;
      const request = api.setStop(wanted);
      pending.current = { wanted };
      const overtaken = restarts.current;
      if (!wanted) {
        const settled = Promise.all([overtaken, request.catch(() => undefined)]).then(() => {
          if (restarts.current === settled) restarts.current = null;
        });
        restarts.current = settled;
      }
      setSending(wanted ? "stop" : "restart");
      setFailure(null);

      const failed = (reason: string): void => {
        const name = wanted ? "Stop" : "Restart";
        setFailure({ wanted, message: `${reason}${name} not confirmed. Try again.` });
      };
      try {
        const answer = await request;
        if (!isNewest()) return;
        setState(answer);
        if (answer.stopped !== wanted) failed("");
      } catch (error) {
        if (!isNewest()) return;
        failed(`${describeError(error)} `);
      }
      pending.current = null;
      setSending(null);
      // Cancels any check that began before the press.
      refresh();

      if (!wanted || overtaken === null) return;
      // The restart that was overtaken may still reach the server after the stop.
      await overtaken;
      if (!isNewest()) return;
      try {
        await api.setStop(true);
      } catch (error) {
        if (isNewest()) failed(`${describeError(error)} `);
      }
      if (isNewest()) refresh();
    },
    [api, refresh],
  );
  const stop = useCallback(() => void send(true), [send]);
  const restart = useCallback(() => void send(false), [send]);

  const uncertain = problem !== null || old || sending === "restart";
  return { state, uncertain, sending, failure, stop, restart };
}

function useIsOld(updatedAt: number | null): boolean {
  const [old, setOld] = useState(false);
  useEffect(() => {
    const since = updatedAt ?? Date.now();
    const check = (): void => {
      setOld(Date.now() - since > OLD_AFTER_MS);
    };
    check();
    const timer = setInterval(check, 500);
    return () => {
      clearInterval(timer);
    };
  }, [updatedAt]);
  return old;
}
