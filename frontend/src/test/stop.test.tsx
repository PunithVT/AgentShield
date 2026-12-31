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

test("a double click never restarts, and restarting is a separate button", async () => {
  await open();
  const button = screen.getByRole("button", { name: "Stop all tools" });
  fireEvent.click(button);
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

/** Makes the server act on a request without ever answering it. */
function silent(when: (method: string, stopped: unknown) => boolean): void {
  server.intercept = ({ method, url, body }) => {
    if (url.pathname !== "/api/stop") return undefined;
    const wanted = (body as { stopped?: boolean } | null)?.stopped;
    if (!when(method, wanted)) return undefined;
    if (method === "PUT") server.stop = { stopped: wanted === true, changed_at: null };
    return new Promise<Response>(() => undefined);
  };
}

test("a stop overtakes a restart that got no answer, and is sent again after it", async () => {
  server.stop = { stopped: true, changed_at: null };
  await open();
  silent((method, wanted) => method === "PUT" && wanted === false);
  fireEvent.click(screen.getByRole("button", { name: "Allow tool calls again" }));
  await pass(200);
  expect(screen.getByText(/Waiting for the server/)).toBeInTheDocument();
  await pass(2_500);
  expect(screen.queryByText(/All tool calls (are|were) blocked/)).toBeNull();

  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(200);
  expect(sent()).toEqual([{ stopped: false }, { stopped: true }]);
  expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();
});

test("a state that was not confirmed for a while is shown as old", async () => {
  server.stop = { stopped: true, changed_at: null };
  await open();
  silent((method) => method === "GET");
  await pass(8_000);
  expect(screen.getByText("All tool calls were blocked")).toBeInTheDocument();
  expect(screen.getByRole("button", { name: "Stop all tools" })).toBeInTheDocument();
});

test("a stop answered with the opposite state is not taken as done", async () => {
  await open();
  server.intercept = ({ method }) =>
    method === "PUT" ? json(200, { stopped: false, changed_at: null }) : undefined;
  fireEvent.click(screen.getByRole("button", { name: "Stop all tools" }));
  await pass(200);
  expect(screen.getByText("Stop not confirmed. Try again.")).toBeInTheDocument();
});

test("a stop is always sent, even if the page already shows one", async () => {
  server.stop = { stopped: true, changed_at: null };
  await open();
  server.stop = { stopped: false, changed_at: null };
  fireEvent.click(screen.getByRole("button", { name: "Stopped" }));
  await pass(200);
  expect(server.stop.stopped).toBe(true);
});

test.each([false, true])(
  "a restart that arrives late cannot undo two presses of stop (first one failed: %s)",
  async (fails) => {
    server.stop = { stopped: true, changed_at: null };
    await open();
    let puts = 0;
    server.intercept = ({ method, body }) => {
      if (method !== "PUT") return undefined;
      puts += 1;
      if ((body as { stopped: boolean }).stopped) {
        return fails && puts === 2 ? json(500, {}) : undefined;
      }
      return new Promise((resolve) =>
        setTimeout(() => {
          server.stop = { stopped: false, changed_at: null };
          resolve(json(200, server.stop));
        }, 3_000),
      );
    };
    fireEvent.click(screen.getByRole("button", { name: "Allow tool calls again" }));
    await pass(200);
    for (let press = 0; press < 2; press += 1) {
      fireEvent.click(screen.getByRole("button", { name: /^Stop/ }));
      await pass(300);
    }
    await pass(6_000);
    expect(server.stop.stopped).toBe(true);
    expect(screen.getByText("All tool calls are blocked")).toBeInTheDocument();
  },
);
