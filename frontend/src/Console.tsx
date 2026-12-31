import { useCallback, useEffect, useState } from "react";

import { Activity } from "./Activity";
import type { Api } from "./api";
import { Approvals } from "./Approvals";
import { StatusLine } from "./StatusLine";
import { useApprovals } from "./useApprovals";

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

  useEffect(() => {
    document.title = `${waiting > 0 ? `(${waiting}) ` : ""}AgentShield`;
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
        <strong className="product">AgentShield</strong>
        <nav aria-label="Views">
          {tab("approvals", waiting > 0 ? `Approvals (${waiting})` : "Approvals")}
          {tab("activity", "Activity")}
        </nav>
        <button type="button" className="sign-out" onClick={onSignOut}>
          Sign out
        </button>
      </header>
      <p className="visually-hidden" role="status">
        {approvals.announcement}
      </p>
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
