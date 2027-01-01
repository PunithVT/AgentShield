import type { Action, ApprovalStatus, AuditEvent, DrillState } from "./api";
import { shortenSession } from "./format";
import { CheckIcon, ClockIcon, CrossIcon, WarningIcon } from "./icons";
import { ServerText } from "./ServerText";

export function OutcomeLabel({ status }: { status: ApprovalStatus }) {
  switch (status) {
    case "approved":
      return (
        <span className="label good">
          <CheckIcon /> Approved
        </span>
      );
    case "denied":
      return (
        <span className="label bad">
          <CrossIcon /> Denied
        </span>
      );
    case "expired":
      return (
        <span className="label">
          <ClockIcon /> Expired
        </span>
      );
    case "withdrawn":
      return (
        <span className="label">
          <CrossIcon /> Withdrawn
        </span>
      );
    case "pending":
      return (
        <span className="label waiting">
          <ClockIcon /> Waiting
        </span>
      );
  }
}

export function DrillLabel({ drill }: { drill: DrillState }) {
  switch (drill) {
    case "caught":
      return (
        <span className="label good">
          <CheckIcon /> Drill caught
        </span>
      );
    case "missed":
      return (
        <span className="label bad">
          <CrossIcon /> Drill missed
        </span>
      );
    case "unanswered":
      return (
        <span className="label">
          <ClockIcon /> Drill expired
        </span>
      );
  }
}

export const ACTION_NAMES: Record<Action, string> = {
  allow: "Allowed",
  deny: "Blocked",
  require_approval: "Needs approval",
};

export function ActionLabel({ action }: { action: Action }) {
  switch (action) {
    case "allow":
      return (
        <span className="label good">
          <CheckIcon /> {ACTION_NAMES.allow}
        </span>
      );
    case "deny":
      return (
        <span className="label bad">
          <CrossIcon /> {ACTION_NAMES.deny}
        </span>
      );
    case "require_approval":
      return (
        <span className="label waiting">
          <ClockIcon /> {ACTION_NAMES.require_approval}
        </span>
      );
  }
}

/** What a gateway started with --watch would have done. These calls did run. */
const WATCHED: [prefix: string, name: string][] = [
  ["would_deny:", "Would block"],
  ["would_ask:", "Would need approval"],
  ["would_change:", "Would change result"],
];

export function EventLabel({ event }: { event: AuditEvent }) {
  const watched = WATCHED.find(([prefix]) => event.rule.startsWith(prefix));
  if (event.action !== "allow" || watched === undefined) {
    return <ActionLabel action={event.action} />;
  }
  return (
    <span className="label waiting">
      <WarningIcon /> {watched[1]}
    </span>
  );
}

/** Who made a call: the agent's name, if it has one, and the session. */
export function Caller({ agent, session }: { agent: string | null; session: string }) {
  return (
    <>
      {agent !== null && (
        <>
          agent{" "}
          <strong>
            <ServerText text={agent} />
          </strong>
          ,{" "}
        </>
      )}
      session <SessionId session={session} />
    </>
  );
}

/** A shortened session id. The full one is in the tooltip. */
export function SessionId({ session }: { session: string }) {
  return (
    <span className="session" title={session}>
      <ServerText text={shortenSession(session)} />
    </span>
  );
}
