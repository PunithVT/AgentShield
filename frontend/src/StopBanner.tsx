import { WarningIcon } from "./icons";
import { formatTime } from "./format";
import type { StopControl } from "./useStop";

/** Says that all tools are stopped, and is the only place to start them again. */
export function StopBanner({ state, uncertain, sending, failure, restart }: StopControl) {
  const stopped = state?.stopped === true;
  let warning = failure?.message ?? null;
  if (warning === null && sending === "restart") {
    warning = "Waiting for the server to allow tool calls again.";
  } else if (warning === null && uncertain) {
    warning = stopped
      ? "Cannot check whether tool calls are still stopped."
      : "Cannot check whether tool calls are stopped.";
  }
  return (
    <div className="stop-banner" role="status">
      {stopped && (
        <div className="stopped">
          <WarningIcon />
          <p>
            <strong>All tool calls {uncertain ? "were" : "are"} blocked</strong>
            {state.changed_at !== null && ` since ${formatTime(Date.parse(state.changed_at))}`}. Calls
            that were already running were not interrupted. Approving a request will not run it.
          </p>
          <button type="button" disabled={sending !== null} onClick={restart}>
            Allow tool calls again
          </button>
        </div>
      )}
      {warning !== null && (
        <p className="problem">
          <WarningIcon />
          <span>{warning}</span>
        </p>
      )}
    </div>
  );
}
