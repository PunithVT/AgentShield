import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

import { App } from "../App";
import { approval, FakeServer, TOKEN } from "./fakeServer";

const CHANGE = { argument: "to", was: "ana@example.com", became: "ana@examp1e.com" };

let server: FakeServer;
beforeEach(() => {
  vi.useFakeTimers();
  server = new FakeServer();
  server.drillScore.enabled = true;
  sessionStorage.setItem("bufferstop.operator-token", TOKEN);
});

async function pass(ms: number): Promise<void> {
  for (let left = ms; left > 0; left -= 100) {
    await act(() => vi.advanceTimersByTimeAsync(Math.min(left, 100)));
  }
}

function request(tool: string): HTMLElement {
  const item = screen.getByRole("heading", { name: tool }).closest("li");
  if (item === null) throw new Error(`No request for ${tool}`);
  return item;
}

function drills(): HTMLElement {
  return screen.getByRole("region", { name: "Drills" });
}

test.each([
  ["Deny", "Drill caught", "You caught 1 of 1"],
  ["Approve", "Drill missed", "You caught 0 of 1"],
])("%s on a drill reveals it", async (button, label, score) => {
  server.approvals = [approval("a")];
  server.drills.set("a", CHANGE);
  render(<App />);
  await pass(600);
  expect(document.body).not.toHaveTextContent(CHANGE.was);

  fireEvent.click(within(request("tool_a")).getByRole("button", { name: button }));
  await pass(300);

  expect(within(request("tool_a")).getByText(label)).toHaveTextContent(label);
  expect(drills()).toHaveTextContent(score);
  expect(drills()).toHaveTextContent(CHANGE.was);
  expect(drills()).toHaveTextContent(CHANGE.became);
  expect(drills().textContent.includes("You approved a drill.")).toBe(button === "Approve");
});

test("After a missed drill, Approve counts down while Deny keeps working", async () => {
  server.approvals = [
    approval("a", { approve_from: new Date(Date.now() + 5_000).toISOString() }),
    approval("b"),
  ];
  render(<App />);
  await pass(600);
  const first = within(request("tool_a"));
  expect(first.getByRole("button", { name: /^Approve in \ds$/ })).toBeDisabled();
  expect(first.getByRole("button", { name: "Deny" })).toBeEnabled();
  await pass(5_000);
  expect(first.getByRole("button", { name: "Approve" })).toBeEnabled();

  // A decision elsewhere can move the moment, and the next poll says so.
  const [, second] = server.approvals;
  if (second !== undefined) second.approve_from = new Date(Date.now() + 9_000).toISOString();
  await pass(2_500);
  expect(within(request("tool_b")).getByRole("button", { name: /^Approve in/ })).toBeDisabled();
});

test("An approval that comes too soon can be tried again", async () => {
  server.approvals = [approval("a")];
  server.intercept = ({ method }) =>
    method === "POST" ? new Response("{}", { status: 429 }) : undefined;
  render(<App />);
  await pass(600);
  fireEvent.click(within(request("tool_a")).getByRole("button", { name: "Approve" }));
  await pass(300);
  expect(screen.getByRole("alert")).toHaveTextContent("Not approved yet.");
  server.intercept = () => undefined;
  fireEvent.click(within(request("tool_a")).getByRole("button", { name: "Approve" }));
  await pass(300);
  expect(within(request("tool_a")).getByText("Approved")).toBeInTheDocument();
});

test("Nothing about drills is shown when they are off", async () => {
  server.drillScore.enabled = false;
  render(<App />);
  await pass(600);
  expect(screen.queryByRole("region", { name: "Drills" })).not.toBeInTheDocument();
});
