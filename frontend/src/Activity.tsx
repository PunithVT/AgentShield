import {
  memo,
  useCallback,
  useEffect,
  useReducer,
  useRef,
  useState,
  type SyntheticEvent,
} from "react";

import { describeError, type Action, type Api, type AuditEvent, type EventPage } from "./api";
import { addNewest, addOlder, EMPTY_LOG, loadNewest, MAX_ROWS, type EventLog } from "./events";
import { formatTime, plural } from "./format";
import { WarningIcon } from "./icons";
import { ACTION_NAMES, EventLabel, SessionId } from "./labels";
import { ServerText } from "./ServerText";
import { StatusLine } from "./StatusLine";
import { usePoll } from "./usePoll";

const POLL_MS = 3_000;
const PAGE_SIZE = 50;

interface Filter {
  action: Action | undefined;
  tool: string;
  agent: string;
}

/** Memoized, because the approvals clock renders the page around it twice a second. */
export const Activity = memo(function Activity({ api }: { api: Api }) {
  const [filter, setFilter] = useState<Filter>({ action: undefined, tool: "", agent: "" });
  const [agent, setAgent] = useState("");
  const [tool, setTool] = useState("");
  const filtered = filter.action !== undefined || filter.tool !== "" || filter.agent !== "";

  const applyNames = (event: SyntheticEvent): void => {
    event.preventDefault();
    setFilter({ ...filter, tool: tool.trim(), agent: agent.trim() });
  };

  return (
    <section aria-labelledby="activity-heading">
      <h1 id="activity-heading">Activity</h1>
      <form className="filters" onSubmit={applyNames}>
        <div>
          <label htmlFor="action-filter">Decision</label>
          <select
            id="action-filter"
            value={filter.action ?? ""}
            onChange={(event) => {
              const value = event.target.value;
              setFilter({ ...filter, action: value === "" ? undefined : (value as Action) });
            }}
          >
            <option value="">All decisions</option>
            {Object.entries(ACTION_NAMES).map(([value, name]) => (
              <option key={value} value={value}>
                {name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label htmlFor="tool-filter">Exact tool name</label>
          <input
            id="tool-filter"
            type="text"
            autoCapitalize="none"
            autoComplete="off"
            spellCheck={false}
            value={tool}
            onChange={(event) => {
              setTool(event.target.value);
            }}
          />
        </div>
        <div>
          <label htmlFor="agent-filter">Exact agent name</label>
          <input
            id="agent-filter"
            type="text"
            autoCapitalize="none"
            autoComplete="off"
            spellCheck={false}
            value={agent}
            onChange={(event) => {
              setAgent(event.target.value);
            }}
          />
        </div>
        <button type="submit">Filter by name</button>
        {filtered && (
          <button
            type="button"
            onClick={() => {
              setTool("");
              setAgent("");
              setFilter({ action: undefined, tool: "", agent: "" });
            }}
          >
            Clear filters
          </button>
        )}
      </form>
      {/* A new key starts a new log, so answers for the old filter are dropped. */}
      <Events
        key={JSON.stringify(filter)}
        api={api}
        action={filter.action}
        tool={filter.tool}
        agent={filter.agent}
        filtered={filtered}
      />
    </section>
  );
});

type LogAction =
  | { type: "newest"; page: EventPage; loadingOlder: boolean }
  | { type: "older"; page: EventPage; before: number };

function logReducer(log: EventLog, action: LogAction): EventLog {
  return action.type === "newest"
    ? addNewest(log, action.page, action.loadingOlder)
    : addOlder(log, action.page, action.before);
}

interface EventsProps {
  api: Api;
  action: Action | undefined;
  tool: string;
  agent: string;
  filtered: boolean;
}

function Events({ api, action, tool, agent, filtered }: EventsProps) {
  const [log, dispatch] = useReducer(logReducer, EMPTY_LOG);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderProblem, setOlderProblem] = useState<string | null>(null);
  const newestId = useRef<number | null>(null);
  const older = useRef<AbortController | null>(null);

  const load = useCallback(
    (signal: AbortSignal) =>
      loadNewest(
        (before) => api.events({ action, tool, agent, before, limit: PAGE_SIZE }, signal),
        newestId.current,
      ),
    [api, action, tool, agent],
  );
  const apply = useCallback((page: EventPage) => {
    newestId.current = page.items[0]?.id ?? newestId.current;
    dispatch({ type: "newest", page, loadingOlder: older.current !== null });
  }, []);
  const { updatedAt, problem } = usePoll(load, apply, POLL_MS);

  useEffect(
    () => () => {
      older.current?.abort();
    },
    [],
  );

  const loadOlder = async (): Promise<void> => {
    const before = log.nextBefore;
    if (before === null || loadingOlder) return;
    const controller = new AbortController();
    older.current = controller;
    setLoadingOlder(true);
    setOlderProblem(null);
    try {
      const page = await api.events(
        { action, tool, agent, before, limit: PAGE_SIZE },
        controller.signal,
      );
      if (!controller.signal.aborted) dispatch({ type: "older", page, before });
    } catch (error) {
      if (!controller.signal.aborted) setOlderProblem(describeError(error));
    }
    if (controller.signal.aborted) return;
    older.current = null;
    setLoadingOlder(false);
  };

  const today = new Date().toDateString();

  return (
    <>
      <StatusLine updatedAt={updatedAt} problem={problem} />
      {updatedAt === null ? (
        <p className="empty">{problem === null ? "Loading activity." : "No activity loaded yet."}</p>
      ) : log.items.length === 0 ? (
        <div className="empty">
          <p>{filtered ? "No events match these filters." : "No tool calls recorded yet."}</p>
          <p className="muted">
            {filtered
              ? "Names must match exactly, including upper and lower case."
              : "Every tool call an agent makes through the gateway is listed here."}
          </p>
        </div>
      ) : (
        <>
          {/* The roles keep table semantics when narrow screens change the display type. */}
          <table role="table" className="events">
            <thead role="rowgroup">
              <tr role="row">
                <th role="columnheader">Time</th>
                <th role="columnheader">Decision</th>
                <th role="columnheader">Tool</th>
                <th role="columnheader">Reason</th>
                <th role="columnheader">Session</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {log.items.map((event) => (
                <EventRow key={event.id} event={event} today={today} />
              ))}
            </tbody>
          </table>
          <div className="older">
            {log.items.length >= MAX_ROWS && (
              <p className="muted">
                This page keeps the newest {plural(log.limit, "event")}. As new events arrive, the
                oldest ones here are removed from the page, not from the log.
              </p>
            )}
            {log.nextBefore === null ? (
              <p className="muted">This is the start of the log.</p>
            ) : (
              <button type="button" onClick={() => void loadOlder()} aria-disabled={loadingOlder}>
                {loadingOlder ? "Loading older" : "Load older"}
              </button>
            )}
            {olderProblem !== null && (
              <p className="problem" role="alert">
                <WarningIcon /> <span>{olderProblem} Older events were not loaded. Try again.</span>
              </p>
            )}
          </div>
        </>
      )}
    </>
  );
}

/** Memoized, because a long log would otherwise render in full on every poll. */
const EventRow = memo(function EventRow({ event, today }: { event: AuditEvent; today: string }) {
  return (
    <tr role="row">
      <td role="cell" className="when">
        <time dateTime={event.time}>{formatTime(event.time, today)}</time>
      </td>
      <td role="cell" className="what">
        <EventLabel event={event} />
      </td>
      <td role="cell" className="which">
        <span className="tool">
          <ServerText text={event.tool} />
        </span>
        <span className="muted detail">
          {event.argument_names.length === 0 ? (
            "No arguments"
          ) : (
            <>
              With <ServerText text={event.argument_names.join(", ")} />
            </>
          )}
        </span>
      </td>
      <td role="cell" className="why">
        <ServerText text={event.reason} />
        <span className="muted detail">
          Rule{" "}
          <span className="rule">
            <ServerText text={event.rule} />
          </span>
        </span>
      </td>
      <td role="cell" className="who">
        <SessionId session={event.session} />
        {event.agent !== null && (
          <span className="muted detail">
            Agent <ServerText text={event.agent} />
          </span>
        )}
        {event.session_labels.length > 0 && (
          <span className="muted detail">
            Has seen <ServerText text={event.session_labels.join(", ")} /> data
          </span>
        )}
      </td>
    </tr>
  );
});
