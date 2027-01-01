import type { DrillScore } from "./api";
import { DrillLabel } from "./labels";
import { ServerText } from "./ServerText";
import type { DrillResult } from "./useApprovals";

/** How the operator does on drills, and what was wrong in the last one. */
export function Drills({ score, last }: { score: DrillScore | null; last: DrillResult | null }) {
  if (score === null || (!score.enabled && last === null)) return null;
  const total = score.caught + score.missed;
  return (
    <section aria-labelledby="drills-heading" className="drills">
      <h2 id="drills-heading">Drills</h2>
      <p>
        {total === 0
          ? "No drills answered in the last 30 days."
          : `You caught ${score.caught} of ${total} in the last 30 days.`}
      </p>
      {score.slowed && (
        <p className="notice">
          <span>
            You approved a drill. Until you catch one, or for a day, each request needs up to 10
            seconds before you can approve it.
          </span>
        </p>
      )}
      {last !== null && (
        <div className={last.caught ? "last-drill" : "last-drill missed"} role="status">
          <DrillLabel drill={last.caught ? "caught" : "missed"} />
          <p>
            That request was made up to test you, and nothing ran. Bufferstop had changed{" "}
            <code>
              <ServerText text={last.argument} />
            </code>
            :
          </p>
          <dl>
            <dt>Real</dt>
            <dd>
              <ServerText text={last.was} markLookAlikes />
            </dd>
            <dt>Drill</dt>
            <dd>
              <ServerText text={last.became} markLookAlikes />
            </dd>
          </dl>
        </div>
      )}
      <p className="muted">
        Now and then a dangerous copy of a real request appears in the list. Deny anything that looks
        wrong, drill or not.
      </p>
    </section>
  );
}
