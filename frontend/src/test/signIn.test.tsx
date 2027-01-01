import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, expect, test } from "vitest";

import { App } from "../App";
import { approval, FakeServer, TOKEN } from "./fakeServer";

let server: FakeServer;
beforeEach(() => {
  server = new FakeServer();
});

async function submit(token: string): Promise<void> {
  const user = userEvent.setup();
  await user.type(screen.getByLabelText("Operator token"), token);
  await user.click(screen.getByRole("button", { name: "Sign in" }));
}

test("signs in, stores the token for the tab and signs out", async () => {
  render(<App />);
  expect(screen.getByLabelText("Operator token")).toHaveAttribute("type", "password");
  await submit(TOKEN);
  await screen.findByText("Nothing is waiting.");
  expect(sessionStorage).toHaveLength(1);

  await userEvent.click(screen.getByRole("button", { name: "Sign out" }));
  expect(screen.getByLabelText("Operator token")).toHaveValue("");
  expect(sessionStorage).toHaveLength(0);
});

test.each(["gateway-token", "tökén"])("rejects the token %s", async (token) => {
  render(<App />);
  await submit(token);
  expect(await screen.findByRole("alert")).toHaveTextContent("That token was not accepted");
  expect(sessionStorage).toHaveLength(0);
});

test("does not blame the token when the server is unreachable", async () => {
  server.offline = true;
  render(<App />);
  await submit(TOKEN);
  expect(await screen.findByRole("alert")).toHaveTextContent("Cannot reach the server. Try again.");
});

test("a 401 while polling signs out and says why", async () => {
  server.approvals = [approval("a")];
  render(<App />);
  await submit(TOKEN);
  await screen.findByText("tool_a");
  server.token = "changed";
  await waitFor(() => screen.getByLabelText("Operator token"), { timeout: 4_000 });
  expect(screen.getByRole("alert")).toHaveTextContent("no longer accepts your token");
  expect(sessionStorage).toHaveLength(0);
  // The title is set just after the page is drawn.
  await waitFor(() => {
    expect(document.title).toBe("Sign in - Bufferstop");
  });
});
