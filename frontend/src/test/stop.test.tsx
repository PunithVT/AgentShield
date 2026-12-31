import { act, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

import { App } from "../App";
import { FakeServer, json, TOKEN } from "./fakeServer";

let server: FakeServer;
beforeEach(() => {
  vi.useFakeTimers();
  server = new FakeServer();
  sessionStorage.setItem("bufferstop.operator-token", TOKEN);
});

async function pass(ms: number): Promise<void> {
  for (let left = ms; left > 0; left -= 100) {
    await act(() => vi.advanceTimersByTimeAsync(Math.min(left, 100)));
  }
}

async function open(): Promise<void> {
  render(<App />);
  await pass(600);
}

function sent(): unknown[] {
  return server.calls.filter((call) => call.method === "PUT").map((call) => call.body);
}

test("a double click stops once, and restarting is a separate button", async () => {
  await open();
  const button = screen.getByRole("button", { name: "Stop all tools" });
  fireEvent.click(button);
  fireEvent.click(button);
  await pass(200);
  fireEvent.click(button);
  await pass(200);
  expect(sent()).toEqual([{ stopped: true }]);
  expect(button).toHaveTextContent("Stopped");
  expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();

  fireEvent.click(screen.getByRole("button", { name: "Allow tool calls again" }));
  await pass(200);
  expect(sent()).toEqual([{ stopped: true }, { stopped: false }]);
  expect(screen.queryByText("All tool calls are blocked")).toBeNull();
  expect(screen.getByRole("button", { name: "Stop all tools" })).toBeInTheDocument();
});

test("a stop by someone else shows up", async () => {
  await open();
  server.stop = { stopped: true, changed_at: new Date(Date.now()).toISOString() };
  await pass(2_500);
  expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();
});

test("a stop that fails says so and can be tried again", async () => {
  await open();
  server.intercept = ({ method }) => (method === "PUT" ? json(500, {}) : undefined);
  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(200);
  expect(screen.getByText(/Stop not confirmed\. Try again\./)).toBeInTheDocument();
  expect(screen.queryByText("All tool calls are blocked")).toBeNull();

  server.intercept = () => undefined;
  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(200);
  expect(screen.queryByText(/not confirmed/)).toBeNull();
  expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();
});

test("says when the state is unknown", async () => {
  server.intercept = ({ url }) =>
    url.pathname === "/api/stop" ? json(200, { stopped: "no" }) : undefined;
  await open();
  expect(screen.getByText("Cannot check whether tool calls are stopped.")).toBeInTheDocument();
});

test("an old state is not shown as fact, and stopping still works", async () => {
  server.stop = { stopped: true, changed_at: new Date(Date.now()).toISOString() };
  await open();
  server.stop = { stopped: false, changed_at: null };
  server.intercept = ({ method, url }) =>
    method === "GET" && url.pathname === "/api/stop" ? json(500, {}) : undefined;
  await pass(2_500);
  expect(screen.getByText("All tool calls were blocked")).toBeInTheDocument();
  expect(
    screen.getByText("Cannot check whether tool calls are still stopped."),
  ).toBeInTheDocument();
  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(200);
  expect(sent()).toEqual([{ stopped: true }]);
});

test("a stop whose answer was lost is confirmed by the next check", async () => {
  await open();
  server.intercept = ({ method }) => {
    if (method !== "PUT") return undefined;
    server.stop = { stopped: true, changed_at: new Date(Date.now()).toISOString() };
    return json(502, {});
  };
  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(2_500);
  expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();
  expect(screen.queryByText(/not confirmed/)).toBeNull();
});
