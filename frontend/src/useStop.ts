import { useCallback, useRef, useState } from "react";

import { describeError, type Api, type StopState } from "./api";
import { usePoll } from "./usePoll";

const STOP_POLL_MS = 2_000;

interface Failure {
  wanted: boolean;
  message: string;
}

export interface StopControl {
  /** Null until loaded. */
  state: StopState | null;
  /** Why the state on screen may be old, or null. */
  problem: string | null;
  sending: boolean;
  /** The last press, if it may not have worked. */
  failure: Failure | null;
  set: (stopped: boolean) => Promise<void>;
}

export function useStop(api: Api): StopControl {
  const [state, setState] = useState<StopState | null>(null);
  const [sending, setSending] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);
  const inFlight = useRef(false);

  const load = useCallback((signal: AbortSignal) => api.stopState(signal), [api]);
  const apply = useCallback((next: StopState) => {
    // An answer from before the press could show the old state.
    if (inFlight.current) return;
    setState(next);
    // The press did work, and only its answer was lost.
    setFailure((last) => (last?.wanted === next.stopped ? null : last));
  }, []);
  const { problem, refresh } = usePoll(load, apply, STOP_POLL_MS);

  const set = useCallback(
    async (stopped: boolean): Promise<void> => {
      if (inFlight.current) return;
      inFlight.current = true;
      setSending(true);
      setFailure(null);
      try {
        setState(await api.setStop(stopped));
      } catch (error) {
        const name = stopped ? "Stop" : "Restart";
        const message = `${describeError(error)} ${name} not confirmed. Try again.`;
        setFailure({ wanted: stopped, message });
      } finally {
        inFlight.current = false;
        setSending(false);
        // Cancels any request that began before the press.
        refresh();
      }
    },
    [api, refresh],
  );

  return { state, problem, sending, failure, set };
}
