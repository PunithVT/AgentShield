import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";

import type { ApprovalStatus, Decision } from "./api";
import { formatTimeLeft, plural } from "./format";
import { CheckIcon, ClockIcon, CrossIcon, WarningIcon } from "./icons";
import { Caller, DrillLabel, OutcomeLabel } from "./labels";
import { hasForeignAddress, splitLookAlikes } from "./lookAlikes";
import { OriginList } from "./OriginList";
import { isExpired, type Entry } from "./queue";
import { ServerText } from "./ServerText";

const HURRY_MS = 30_000;

interface Props {
  entry: Entry;
  now: number;
  /** How the request ended according to the server, once known. */
  settledAs: ApprovalStatus | undefined;
  onDecide: (id: string, decision: Decision) => Promise<void>;
}

export function ApprovalRequest({ entry, now, settledAs, onDecide }: Props) {
  const { approval, sending, problem } = entry;
  const card = useRef<HTMLLIElement>(null);
  const result = useRef<HTMLParagraphElement>(null);
  const headingId = `request-${approval.id}`;
  const open = entry.outcome === null && (sending !== null || !isExpired(approval, now));
  const wait = approval.approve_from === null ? 0 : Date.parse(approval.approve_from) - now;
  const timeLeft = Date.parse(approval.expires_at) - now;

  // The pressed button was disabled or removed, which drops keyboard focus. Put
  // it on the result, unless the operator has already moved on.
  const decided = useRef(false);
  useEffect(() => {
    if (!decided.current || (entry.outcome === null && problem === null)) return;
    decided.current = false;
    const active = document.activeElement;
    if (active === document.body || card.current?.contains(active)) {
      result.current?.focus({ preventScroll: true });
    }
  }, [entry.outcome, problem]);

  const decide = (decision: Decision): void => {
    decided.current = true;
    void onDecide(approval.id, decision);
  };

  return (
    <li ref={card} className={open ? "request" : "request finished"}>
      <div className="request-head">
        <h2 id={headingId} className="tool">
          <ServerText text={approval.tool} markLookAlikes />
        </h2>
        {open ? (
          <span className={timeLeft < HURRY_MS ? "time-left hurry" : "time-left"} role="timer">
            <ClockIcon /> {formatTimeLeft(timeLeft)} left
          </span>
        ) : (
          // Keeps its space, so that a long tool name does not wrap differently.
          <span className="time-left over" aria-hidden="true">
            <ClockIcon /> 0:00 left
          </span>
        )}
      </div>
      <p className="reason">
        <ServerText text={approval.reason} />
      </p>
      <OriginList origins={approval.origins ?? []} />
      <Arguments text={approval.arguments} labelledBy={headingId} />
      <div className="request-foot">
        {open ? (
          <div className="decision">
            <button
              type="button"
              className="approve"
              aria-describedby={headingId}
              disabled={sending !== null || wait > 0}
              onClick={() => {
                decide("approve");
              }}
            >
              <CheckIcon /> {" "}
              {sending === "approve"
                ? "Approving"
                : wait > 0
                  ? `Approve in ${Math.ceil(wait / 1000)}s`
                  : "Approve"}
            </button>
            <button
              type="button"
              className="deny"
              aria-describedby={headingId}
              disabled={sending !== null}
              onClick={() => {
                decide("deny");
              }}
            >
              <CrossIcon /> {sending === "deny" ? "Denying" : "Deny"}
            </button>
          </div>
        ) : (
          <p ref={result} className="result" tabIndex={-1}>
            <Result entry={entry} settledAs={settledAs} />
          </p>
        )}
        {/* A problem replaces the details, so that the requests below do not move. */}
        {open && problem !== null ? (
          <p ref={result} className="problem" role="alert" tabIndex={-1}>
            <WarningIcon /> <span>{problem}</span>
          </p>
        ) : (
          <p className="muted">
            From <Caller agent={approval.agent} session={approval.session} />, rule{" "}
            <span className="rule">
              <ServerText text={approval.rule} />
            </span>
          </p>
        )}
      </div>
    </li>
  );
}

function Result({ entry, settledAs }: Pick<Props, "entry" | "settledAs">) {
  const decided = settledAs === "approved" || settledAs === "denied" ? settledAs : null;
  const { sent, unconfirmed } = entry;
  if (entry.drill !== null) return <DrillLabel drill={entry.drill} />;
  const asSent = decided !== null && sent.includes(decided === "approved" ? "approve" : "deny");
  if (entry.outcome === "withdrawn" || settledAs === "withdrawn") {
    return (
      <span className="label">
        <CrossIcon />
        <span>
          {entry.outcome === "conflict" && !unconfirmed && "Your decision was not used. "}
          The agent stopped waiting. The call did not run.
        </span>
      </span>
    );
  }

  switch (entry.outcome) {
    case "approved":
    case "denied":
      return <OutcomeLabel status={entry.outcome} />;
    case "conflict":
      // An earlier try whose answer was lost was probably the one that counted.
      if (decided !== null && unconfirmed && asSent) return <OutcomeLabel status={decided} />;
      return (
        <span className="label waiting">
          <WarningIcon />
          <span>
            {/* Browsers can resend a request by themselves, so a match is never called unused. */}
            {unconfirmed || asSent || settledAs === undefined
              ? "This request"
              : "Your decision was not used. The request"}{" "}
            {decided !== null
              ? `was already ${decided}.`
              : settledAs === "expired"
                ? "had expired."
                : "was already decided or had ended."}
          </span>
        </span>
      );
    case "missing":
      return (
        <span className="label waiting">
          <WarningIcon /> {" "}
          <span>
            {!unconfirmed && "Your decision was not used. "}The server has no such request.
          </span>
        </span>
      );
    case "gone":
    case "expired":
    case null:
      if (decided !== null) return <OutcomeLabel status={decided} />;
      return (
        <span className="label">
          <ClockIcon />
          <span>
            {settledAs === "expired" || (entry.outcome !== "gone" && !unconfirmed)
              ? "Expired without a decision"
              : unconfirmed
                ? "No longer waiting. Your decision was not confirmed."
                : "Decided elsewhere, withdrawn or expired"}
          </span>
        </span>
      );
  }
}

/** The exact arguments. Long ones scroll, and the caption always gives their full size. */
const Arguments = memo(function Arguments({
  text,
  labelledBy,
}: {
  text: string | null;
  labelledBy: string;
}) {
  const block = useRef<HTMLPreElement>(null);
  const [overflows, setOverflows] = useState(false);
  const [expanded, setExpanded] = useState(false);

  useLayoutEffect(() => {
    const element = block.current;
    if (element === null) return;
    const measure = (): void => {
      setOverflows(element.scrollHeight > element.clientHeight + 1);
    };
    measure();
    const observer = new ResizeObserver(measure);
    observer.observe(element);
    return () => {
      observer.disconnect();
    };
  }, [text]);

  if (text === null || text === "") {
    return (
      <p className="problem">
        <WarningIcon /> <span>The gateway did not send the arguments for this call.</span>
      </p>
    );
  }
  const captionId = `${labelledBy}-arguments`;
  const size = `${plural(text.split("\n").length, "line")}, ${plural(text.length, "character")}`;
  return (
    <div className="arguments">
      {splitLookAlikes(text).some((part) => part.lookAlikes.length > 0) && (
        <p className="notice">
          <WarningIcon />
          <span>
            Some words below use letters from another alphabet that look like A to Z, which can
            make a wrong name look right. Each is marked, with the codes of those letters after it.
          </span>
        </p>
      )}
      {hasForeignAddress(text) && (
        <p className="muted address-note">
          An email address or URL below has letters other than plain A to Z. Check that it is the
          right one.
        </p>
      )}
      <div className="arguments-caption">
        <span id={captionId}>
          Arguments <span className="muted">({size})</span>
        </span>
        {overflows && !expanded && <strong>Scroll to read all of it</strong>}
        {(overflows || expanded) && (
          <button
            type="button"
            className="link"
            aria-expanded={expanded}
            onClick={() => {
              setExpanded(!expanded);
            }}
          >
            {expanded ? "Show less" : "Show all"}
          </button>
        )}
      </div>
      <pre
        ref={block}
        className={expanded ? "expanded" : undefined}
        // Scrollable regions need keyboard focus to be scrolled without a mouse.
        tabIndex={overflows ? 0 : undefined}
        role="region"
        aria-labelledby={`${labelledBy} ${captionId}`}
      >
        <ServerText text={text} markLookAlikes />
      </pre>
    </div>
  );
});
