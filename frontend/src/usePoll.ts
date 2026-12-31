import { useCallback, useEffect, useRef, useState } from "react";

import { describeError } from "./api";

export interface PollState {
  /** When data last arrived, in local time. Null until the first success. */
  updatedAt: number | null;
  /** Why the latest attempt failed, or null if it worked. */
  problem: string | null;
}

/**
 * Runs `load` again `intervalMs` after each run ends, so runs never overlap.
 *
 * `load` and `onData` must be stable. A refresh cancels the current run, so an
 * older response can never be applied after a newer one.
 */
export function usePoll<T>(
  load: (signal: AbortSignal) => Promise<T>,
  onData: (data: T) => void,
  intervalMs: number,
): PollState & { refresh: () => void } {
  const [state, setState] = useState<PollState>({ updatedAt: null, problem: null });
  const runNow = useRef<() => void>(() => undefined);

  useEffect(() => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    let current = new AbortController();

    const run = async (): Promise<void> => {
      clearTimeout(timer);
      current.abort();
      const own = new AbortController();
      current = own;
      try {
        const data = await load(own.signal);
        if (own.signal.aborted) return;
        onData(data);
        setState({ updatedAt: Date.now(), problem: null });
      } catch (error) {
        if (own.signal.aborted) return;
        setState((last) => ({ ...last, problem: describeError(error) }));
      }
      timer = setTimeout(() => void run(), intervalMs);
    };

    // Browsers slow timers down in background tabs, so catch up on return.
    const onVisible = (): void => {
      if (!document.hidden) void run();
    };

    runNow.current = () => void run();
    document.addEventListener("visibilitychange", onVisible);
    void run();
    return () => {
      runNow.current = () => undefined;
      document.removeEventListener("visibilitychange", onVisible);
      clearTimeout(timer);
      current.abort();
    };
  }, [load, onData, intervalMs]);

  const refresh = useCallback(() => {
    runNow.current();
  }, []);
  return { ...state, refresh };
}
