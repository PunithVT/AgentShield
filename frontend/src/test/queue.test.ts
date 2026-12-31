import { expect, test } from "vitest";

import { queueReducer, type Entry, type QueueAction } from "../queue";
import { approval } from "./fakeServer";

const now = Date.now();
const [a, b] = [approval("a"), approval("b")];

function run(...actions: QueueAction[]): Entry[] {
  return actions.reduce(queueReducer, []);
}

const polled = (pending: (typeof a)[], at = now, hidden = false): QueueAction => ({
  type: "polled",
  pending,
  now: at,
  hidden,
});

test("a poll that started before the decision does not reopen the request", () => {
  const entries = run(
    polled([a]),
    { type: "sending", id: "a", decision: "deny" },
    polled([]),
    { type: "finished", id: "a", outcome: "denied", now },
    polled([a]),
  );
  expect(entries.map((entry) => entry.outcome)).toEqual(["denied"]);
});

test("a request that leaves the server's list is marked as gone", () => {
  expect(run(polled([a, b]), polled([b])).map((entry) => entry.outcome)).toEqual(["gone", null]);
});

test("old finished requests are dropped only when no live button would move", () => {
  const later = now + 61_000;
  const above = [polled([a, b]), polled([b]), polled([b], later)];
  expect(run(...above)).toHaveLength(2);
  expect(run(...above, polled([b], later, true))).toHaveLength(1);
  expect(run(polled([a, b]), polled([a]), polled([a], later))).toHaveLength(1);
});
