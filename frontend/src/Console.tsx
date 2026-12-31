import { useCallback, useEffect, useState } from "react";

import { Activity } from "./Activity";
import type { Api } from "./api";
import { Approvals } from "./Approvals";
import { StopIcon } from "./icons";
import { StatusLine } from "./StatusLine";
import { StopBanner } from "./StopBanner";
import { useApprovals } from "./useApprovals";
import { useStop } from "./useStop";

type View = "approvals" | "activity";

interface Props {
  api: Api;
  onSignOut: () => void;
}

/** The signed-in page. Approvals keep polling whichever view is open. */
export function Console({ api, onSignOut }: Props) {
  const [view, setView] = useState<View>("approvals");
  const approvals = useApprovals(api);
  const { waiting } = approvals;
  const stop = useStop(api);
  const stopped = stop.state?.stopped === true && !stop.uncertain;

  useEffect(() => {
    document.title = `${waiting > 0 ? `(${waiting}) ` : ""}Bufferstop`;
  }, [waiting]);

  const tab = useCallback(
    (name: View, label: string) => (
      <button
        type="button"
        aria-current={view === name ? "page" : undefined}
        onClick={() => {
          setView(name);
        }}
      >
        {label}
      </button>
    ),
    [view],
  );

  return (
    <>
      <header className="top">
        <strong className="product">Bufferstop</strong>
        <nav aria-label="Views">
          {tab("approvals", waiting > 0 ? `Approvals (${waiting})` : "Approvals")}
          {tab("activity", "Activity")}
        </nav>
        {/* Always sends a stop, because the state shown can be seconds old. It never turns
            into the restart button, so a double click cannot undo a stop. */}
        <button type="button" className={stopped ? "stop done" : "stop"} onClick={stop.stop}>
          <StopIcon />
          {stopped ? "Stopped" : "Stop all tools"}
        </button>
        <button type="button" className="sign-out" onClick={onSignOut}>
          Sign out
        </button>
      </header>
      <p className="visually-hidden" role="status">
        {approvals.announcement}
      </p>
      <StopBanner {...stop} />
      <main className="page">
        {view === "approvals" ? (
          <>
            <StatusLine updatedAt={approvals.updatedAt} problem={approvals.problem} />
            <Approvals {...approvals} />
          </>
        ) : (
          <Activity api={api} />
        )}
      </main>
    </>
  );
}
