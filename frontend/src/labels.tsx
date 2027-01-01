import type { Action, ApprovalStatus, DrillState } from "./api";
import { shortenSession } from "./format";
import { CheckIcon, ClockIcon, CrossIcon } from "./icons";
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

/** A shortened session id. The full one is in the tooltip. */
export function SessionId({ session }: { session: string }) {
  return (
    <span className="session" title={session}>
      <ServerText text={shortenSession(session)} />
    </span>
  );
}
