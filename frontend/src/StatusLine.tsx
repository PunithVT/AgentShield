import { WarningIcon } from "./icons";
import { formatTime } from "./format";
import type { PollState } from "./usePoll";

/** Says whether the data on screen is current. Always present, so it never shifts the page. */
export function StatusLine({ updatedAt, problem }: PollState) {
  let text = "Up to date";
  if (problem !== null) {
    const data = updatedAt === null ? "" : ` Showing old data from ${formatTime(updatedAt)}.`;
    text = `${problem}${data} Still trying.`;
  } else if (updatedAt === null) {
    text = "Loading";
  }
  return (
    <p className={problem === null ? "status-line" : "status-line stale"} role="status">
      {problem !== null && <WarningIcon />}
      <span>{text}</span>
    </p>
  );
}
