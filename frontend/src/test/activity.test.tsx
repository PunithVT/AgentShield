import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test, vi } from "vitest";

import { Activity } from "../Activity";
import { Api } from "../api";
import { Console } from "../Console";
import { addNewest, addOlder, EMPTY_LOG, loadNewest, MAX_ROWS } from "../events";
import { formatTime, shortenSession } from "../format";
import { auditEvent, FakeServer, json, TOKEN } from "./fakeServer";

// Each row and the page around it use these, so their calls count the renders.
vi.mock("../format", async (importOriginal) => {
  const format = await importOriginal<typeof import("../format")>();
  return {
    ...format,
    formatTime: vi.fn(format.formatTime),
    shortenSession: vi.fn(format.shortenSession),
  };
});

let server: FakeServer;
let api: Api;
beforeEach(() => {
  server = new FakeServer();
  api = new Api(TOKEN);
});

const range = (from: number, to: number) =>
  Array.from({ length: to - from + 1 }, (_, index) => auditEvent(from + index));

const shownIds = (): number[] =>
  screen
    .getAllByText(/^tool_\d+$/)
    .map((element) => Number(element.textContent.replace("tool_", "")));

const ids = (log: { items: { id: number }[] }) => log.items.map((event) => event.id);

const descending = (from: number, to: number) =>
  Array.from({ length: from - to + 1 }, (_, index) => from - index);

test("a burst larger than one page leaves no gap and keeps older pages", async () => {
  server.events = range(1, 120);
  render(<Activity api={api} />);
  await userEvent.click(await screen.findByRole("button", { name: "Load older" }));
  await waitFor(() => {
    expect(shownIds()).toEqual(descending(120, 21));
  });

  server.events = range(1, 250);
  await waitFor(
    () => {
      expect(shownIds()).toEqual(descending(250, 21));
    },
    { timeout: 4_500 },
  );
  await userEvent.click(screen.getByRole("button", { name: "Load older" }));
  await screen.findByText("This is the start of the log.");
  expect(shownIds()).toEqual(descending(250, 1));
}, 15_000);

test("calls that were only watched are not shown as plainly allowed", async () => {
  server.events = [
    auditEvent(1, { rule: "would_deny:data_flow" }),
    auditEvent(2, { rule: "would_ask:tool_requires_approval" }),
    auditEvent(3, { rule: "would_change:sensitive_result_redacted" }),
  ];
  render(<Activity api={api} />);
  const row = (id: number) => screen.getByText(`tool_${id}`).closest("tr");
  await screen.findByText("tool_1");
  expect(row(1)).toHaveTextContent("Would block");
  expect(row(2)).toHaveTextContent("Would need approval");
  expect(row(3)).toHaveTextContent("Would change result");
});

test("filters by decision and exact tool name", async () => {
  server.events = [
    auditEvent(1, { tool: "send_email", action: "deny" }),
    auditEvent(2, { tool: "send_email" }),
    auditEvent(3, { tool: "read" }),
  ];
  render(<Activity api={api} />);
  await screen.findByText("read");
  await userEvent.type(screen.getByLabelText("Exact tool name"), "send_email{Enter}");
  await userEvent.selectOptions(screen.getByLabelText("Decision"), "Blocked");
  await waitFor(() => {
    expect(screen.getAllByText("send_email")).toHaveLength(1);
  });
  expect(server.calls.at(-1)?.url.search).toBe("?action=deny&tool=send_email&limit=50");

  await userEvent.click(screen.getByRole("button", { name: "Clear filters" }));
  await screen.findByText("read");
});

test("shows the agent's name and filters by it", async () => {
  server.events = [auditEvent(1, { agent: "research" }), auditEvent(2)];
  render(<Activity api={api} />);
  await screen.findByText("tool_2");
  expect(screen.getByText("tool_1").closest("tr")).toHaveTextContent("Agent research");
  expect(screen.getByText("tool_2").closest("tr")).not.toHaveTextContent("Agent");
  await userEvent.type(screen.getByLabelText("Exact agent name"), "research{Enter}");
  await waitFor(() => {
    expect(shownIds()).toEqual([1]);
  });
});

test("a failed catch-up is not applied in part", async () => {
  const fetchPage = vi
    .fn<(before?: number) => Promise<{ items: ReturnType<typeof range>; next_before: number }>>()
    .mockResolvedValueOnce({ items: range(9, 10), next_before: 9 })
    .mockRejectedValueOnce(new Error("offline"));
  await expect(loadNewest(fetchPage, 3)).rejects.toThrow("offline");
});

test("merging the same events twice makes no duplicates", () => {
  const first = addNewest(EMPTY_LOG, { items: range(5, 8), next_before: 5 });
  const older = addOlder(first, { items: range(3, 5), next_before: 3 }, 5);
  const again = addNewest(older, { items: range(6, 9), next_before: 6 });
  expect(again.items.map((event) => event.id)).toEqual(descending(9, 3));
  expect(again.nextBefore).toBe(3);
});

test("the approvals clock and later polls do not render the rows again", async () => {
  vi.useFakeTimers();
  server.events = range(1, 30);
  render(<Console api={api} onSignOut={() => undefined} />);
  act(() => {
    screen.getByRole("button", { name: "Activity" }).click();
  });
  await act(() => vi.advanceTimersByTimeAsync(100));
  expect(shownIds()).toHaveLength(30);

  // The list asks for today's date whenever it renders. The next poll is after 3 s.
  const listRenders = vi.spyOn(Date.prototype, "toDateString");
  for (let step = 0; step < 20; step++) await act(() => vi.advanceTimersByTimeAsync(100));
  expect(listRenders).not.toHaveBeenCalled();

  vi.mocked(formatTime).mockClear();
  vi.mocked(shortenSession).mockClear();
  server.events.push(auditEvent(31));
  for (let step = 0; step < 35; step++) await act(() => vi.advanceTimersByTimeAsync(100));
  expect(shownIds()).toHaveLength(31);
  // Only the new row.
  expect(shortenSession).toHaveBeenCalledTimes(1);
  expect(formatTime).toHaveBeenCalledTimes(1);
});

test("new events push out the oldest rows, which can be loaded again", () => {
  const full = addNewest(EMPTY_LOG, {
    items: range(11, 10 + MAX_ROWS).reverse(),
    next_before: 11,
  });
  const newer = { items: range(MAX_ROWS - 9, MAX_ROWS + 20).reverse(), next_before: MAX_ROWS - 9 };
  const pushed = addNewest(full, newer);
  expect(ids(pushed)).toEqual(descending(MAX_ROWS + 20, 21));
  expect(pushed.nextBefore).toBe(21);

  const older = addOlder(pushed, { items: range(1, 20).reverse(), next_before: null }, 21);
  expect(ids(older)).toEqual(descending(MAX_ROWS + 20, 1));
  // The rows that were asked for stay when nothing new arrives.
  expect(ids(addNewest(older, newer))).toEqual(ids(older));
});

test("events that arrive while older ones load leave no gap", () => {
  const full = addNewest(EMPTY_LOG, {
    items: range(11, 10 + MAX_ROWS).reverse(),
    next_before: 11,
  });
  const newer = { items: range(MAX_ROWS - 9, MAX_ROWS + 20).reverse(), next_before: MAX_ROWS - 9 };
  const page = { items: range(1, 10).reverse(), next_before: null };
  expect(ids(addOlder(addNewest(full, newer, true), page, 11))).toEqual(
    descending(MAX_ROWS + 20, 1),
  );
  const pushed = addNewest(full, newer);
  expect(addOlder(pushed, page, 11)).toBe(pushed);
});

test("a burst larger than the page keeps replaces the list instead of leaving a gap", async () => {
  const total = MAX_ROWS + 500;
  const fetchPage = vi.fn((before = total + 1) =>
    Promise.resolve({ items: range(before - 50, before - 1).reverse(), next_before: before - 50 }),
  );
  const page = await loadNewest(fetchPage, 60);
  expect(fetchPage).toHaveBeenCalledTimes(MAX_ROWS / 50);
  const log = addNewest(addNewest(EMPTY_LOG, { items: range(11, 60), next_before: 11 }), page);
  expect(ids(log)).toEqual(descending(total, 501));
  expect(log.nextBefore).toBe(501);
});

test("says so when the page keeps no more rows", async () => {
  server.intercept = ({ url }) =>
    url.pathname === "/api/events"
      ? json(200, { items: range(2, MAX_ROWS + 1).reverse(), next_before: 2 })
      : undefined;
  render(<Activity api={api} />);
  expect(await screen.findByText(/This page keeps the newest 2,000 events\./)).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Load older" })).toBeInTheDocument();
}, 15_000);
