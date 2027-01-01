import type { Origin } from "./api";
import { WarningIcon } from "./icons";
import { ServerText } from "./ServerText";

/** Where the agent had seen the values in a request, untrusted places first. */
export function OriginList({ origins }: { origins: Origin[] }) {
  if (origins.length === 0) return null;
  const sorted = [...origins].sort((a, b) => Number(b.untrusted) - Number(a.untrusted));
  return (
    <ul className="origins" aria-label="Where these values came from">
      {sorted.map((origin) => (
        <li
          key={`${origin.argument} ${origin.value}`}
          className={origin.untrusted ? "notice" : "muted"}
        >
          {origin.untrusted && <WarningIcon />}
          <span>
            <code>
              <ServerText text={origin.value} markLookAlikes />
            </code>{" "}
            in{" "}
            <code>
              <ServerText text={origin.argument} />
            </code>{" "}
            came from {origin.untrusted && "untrusted content: "}
            {origin.kind === "result" ? "what " : "the description of "}
            <code>
              <ServerText text={origin.tool} />
            </code>
            {origin.kind === "result" && " returned"}.
            {origin.untrusted && " Check that it is the right one."}
          </span>
        </li>
      ))}
    </ul>
  );
}
