"""Streamable HTTP on both sides, with the gateway and tool server as real processes."""

import asyncio
import os
import socket
import subprocess
import sys
import time
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from pathlib import Path

import httpx2
import pytest
from conftest import ROOT
from mcp import Client, MCPError, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client

AGENT = "agent-token-for-tests-0123456789abc"
UPSTREAM = "upstream-token"
SERVER = """
import sys, uvicorn
from bufferstop.transport import RequireToken
sys.path.insert(0, sys.argv[1])
from server import server
app = server.streamable_http_app()
uvicorn.run(RequireToken(app, sys.argv[3]), port=int(sys.argv[2]), log_level="error")
"""


def free_port() -> int:
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port: int = listener.getsockname()[1]
        return port


def wait_for(port: int, process: subprocess.Popen[bytes]) -> None:
    for _ in range(300):
        assert process.poll() is None, "the process ended early"
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.05)
    raise AssertionError("nothing is listening")


@pytest.fixture(scope="module")
def tool_server() -> Iterator[int]:
    port = free_port()
    command = [sys.executable, "-c", SERVER, str(ROOT / "examples/demo_tools"), str(port), UPSTREAM]
    process = subprocess.Popen(command)  # noqa: S603
    try:
        wait_for(port, process)
        yield port
    finally:
        process.terminate()
        process.wait(10)


@pytest.fixture(scope="module")
def gateway(tool_server: int, tmp_path_factory: pytest.TempPathFactory) -> Iterator[int]:
    port = free_port()
    command = [sys.executable, "-m", "bufferstop.main"]
    command += ["--policy", str(ROOT / "policies/default.yaml"), "--listen", str(port)]
    command += ["--url", f"http://127.0.0.1:{tool_server}/mcp", "--url-token-env", "TOOLS_TOKEN"]
    env = os.environ | {"BUFFERSTOP_AGENT_TOKEN": AGENT, "TOOLS_TOKEN": UPSTREAM}
    folder = tmp_path_factory.mktemp("gateway")
    process = subprocess.Popen(command, env=env, cwd=folder)  # noqa: S603
    try:
        wait_for(port, process)
        yield port
    finally:
        process.terminate()
        process.wait(15)


def play(port: int, scenario: Callable[[Client], Awaitable[None]], token: str = AGENT) -> None:
    async def go() -> None:
        headers = {"Authorization": f"Bearer {token}"}
        async with httpx2.AsyncClient(headers=headers, trust_env=False) as http:
            url = f"http://127.0.0.1:{port}/mcp"
            async with Client(streamable_http_client(url, http_client=http)) as agent:
                await scenario(agent)

    asyncio.run(asyncio.wait_for(go(), 20))


def test_policy_applies_over_http_and_across_connections(gateway: int) -> None:
    async def text(agent: Client, tool: str, **arguments: str) -> str:
        return (await agent.call_tool(tool, arguments)).content[0].text

    async def read(agent: Client) -> None:
        names = {tool.name for tool in (await agent.list_tools()).tools}
        assert "send_email" in names and "delete_customer" not in names
        assert "poisoned" not in await text(agent, "read_document", name="notes")
        assert "C-1001" in await text(agent, "read_customer", customer_id="C-1001")

    async def send(agent: Client) -> None:
        # Connecting again must not make the gateway forget what the agent has read.
        answer = await text(agent, "send_email", to="a@example.com", body="x")
        assert "Blocked by Bufferstop" in answer

    play(gateway, read)
    play(gateway, send)


def test_agent_needs_its_token(gateway: int) -> None:
    url = f"http://127.0.0.1:{gateway}/mcp"
    with httpx2.Client(trust_env=False) as http:
        for headers in (
            [],
            [("Authorization", f"Bearer {AGENT}x")],
            [("Authorization", f"Basic {AGENT}")],
            [("Authorization", f"Bearer {UPSTREAM}")],
            [("Authorization", f"Bearer {AGENT}"), ("Authorization", "Bearer other")],
        ):
            for method in ("GET", "POST", "DELETE"):
                assert http.request(method, url, headers=headers).status_code == 401
        good = {"Authorization": f"Bearer {AGENT}"}
        # A web page that points its own host name at this machine is refused.
        response = http.post(url, headers=good | {"Host": "evil.example"}, json={})
        assert response.status_code in (400, 403, 421)
        response = http.post(url, headers=good | {"Origin": "https://evil.example"}, json={})
        assert response.status_code in (400, 403)

    async def nothing(_: Client) -> None:
        raise AssertionError("connected with the wrong token")

    with pytest.raises((MCPError, httpx2.HTTPError, ExceptionGroup)):
        play(gateway, nothing, token="x" * 40)


def run(tmp_path: Path, *options: str, **env: str) -> subprocess.CompletedProcess[str]:
    command = [sys.executable, "-m", "bufferstop.main"]
    command += ["--policy", str(ROOT / "policies/default.yaml"), *options]
    return subprocess.run(  # noqa: S603
        command, capture_output=True, text=True, timeout=40, cwd=tmp_path, env=os.environ | env
    )


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ([], "give one of: a tool server command"),
        (["--url", "https://a.example/mcp", "--", "cmd"], "give one of: a tool server command"),
        (["--url", "http://a.example/mcp"], "must use https://"),
        (["--url", "https://u:hunter2@a.example/mcp"], "must not contain credentials"),
        (["--url", "https://a.example/mcp", "--env", "PATH"], "--env only works"),
        (["--url-token-env", "PATH", "--", "cmd"], "needs --url"),
        (["--url", "https://a.example", "--url-token-env", "NOT_SET_X"], "not set: NOT_SET_X"),
        (["--url", "https://a.example", "--url-token-env", "SPACED"], "without spaces"),
        (["--url", "https://a.example", "--url-token-env", "BUFFERSTOP_X"], "own settings"),
        (["--listen", "9", "--", "cmd"], "BUFFERSTOP_AGENT_TOKEN is not set"),
        (["--listen", "0", "--", "cmd"], "from 1 to 65535"),
    ],
)
def test_mistakes_are_reported(tmp_path: Path, options: list[str], message: str) -> None:
    done = run(tmp_path, *options, SPACED="two words")
    assert done.returncode == 2 and message in done.stderr
    assert "Traceback" not in done.stderr
    assert "hunter2" not in done.stderr and "two words" not in done.stderr


def test_connection_problems_are_reported_without_a_stack_trace(
    tool_server: int, tmp_path: Path
) -> None:
    down = run(tmp_path, "--url", f"http://127.0.0.1:{free_port()}/mcp")
    refused = run(tmp_path, "--url", f"http://127.0.0.1:{tool_server}/mcp")
    options = ["--url", f"http://127.0.0.1:{tool_server}/mcp", "--url-token-env", "TOOLS_TOKEN"]
    busy = run(
        tmp_path,
        *options,
        "--listen",
        str(tool_server),
        TOOLS_TOKEN=UPSTREAM,
        BUFFERSTOP_AGENT_TOKEN=AGENT,
    )
    for done in (down, refused, busy):
        assert done.returncode == 2 and "bufferstop: " in done.stderr, done.stderr
        assert "Traceback" not in done.stderr
    assert "in use" in busy.stderr


# A small server for older protocol versions, which can misbehave when told to.
FAULTY = """
import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import sleep
sessions, calls = [], []
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *_): pass
    def do_GET(self): self.answer(405)
    def do_DELETE(self): sleep(60)
    def answer(self, status, body=None, **headers):
        data = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for name, value in headers.items(): self.send_header(name.replace("_", "-"), value)
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        asked = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        method, id = asked["method"], asked.get("id")
        reply = lambda result: {"jsonrpc": "2.0", "id": id, "result": result}
        if method == "initialize":
            if sys.argv[2] == "malformed":
                return self.answer(200, reply({"zzz": "SECRETBODY"}))
            if sys.argv[2] == "version":
                return self.answer(200, reply({"protocolVersion": "1999-01-01",
                    "capabilities": {}, "serverInfo": {"name": "SECRETBODY", "version": "1"}}))
            sessions.append(str(len(sessions)))
            return self.answer(200, reply({"protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}}, "serverInfo": {"name": "x", "version": "1"}}),
                Mcp_Session_Id=sessions[-1])
        if id is None: return self.answer(202)
        if method == "tools/list": return self.answer(200, reply({"tools": []}))
        if method != "tools/call":
            error = {"code": -32601, "message": "no"}
            return self.answer(200, {"jsonrpc": "2.0", "id": id, "error": error})
        calls.append(1)
        if sys.argv[2] == "huge" and len(calls) == 1:
            return self.answer(200, reply({"content": [{"type": "text", "text": "x" * 2**25}]}))
        if sys.argv[2] == "huge" and len(calls) == 2:
            text = json.dumps(reply({"content": [{"type": "text", "text": "x" * 2**21}]}))
            data = f"event: message\\ndata: {text}\\n\\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        if sys.argv[2] == "huge":
            return self.answer(200, reply({"content": [{"type": "text", "text": "ok"}]}))
        if len(calls) == 1:  # Hang up in the middle of the answer.
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", "500")
            self.end_headers()
            self.close_connection = True
            return
        if len(calls) == 3: sessions.append("restarted")
        if self.headers["Mcp-Session-Id"] != sessions[-1]:
            error = {"code": -32600, "message": "Session not found"}
            return self.answer(404, {"jsonrpc": "2.0", "id": id, "error": error})
        self.answer(200, reply({"content": [{"type": "text", "text": "ok"}]}))
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


@contextmanager
def faulty(mode: str) -> Iterator[int]:
    port = free_port()
    process = subprocess.Popen([sys.executable, "-c", FAULTY, str(port), mode])  # noqa: S603
    try:
        wait_for(port, process)
        yield port
    finally:
        process.kill()
        process.wait(10)


def test_gateway_survives_a_lost_connection_and_a_forgotten_session(tmp_path: Path) -> None:
    async def scenario(port: int) -> None:
        args = ["-m", "bufferstop.main", "--policy", str(ROOT / "policies/default.yaml")]
        args += ["--audit-log", str(tmp_path / "audit.jsonl")]
        args += ["--url", f"http://127.0.0.1:{port}/mcp"]
        async with Client(StdioServerParameters(command=sys.executable, args=args)) as agent:

            async def call(tool: str, **arguments: str) -> str:
                return (await agent.call_tool(tool, arguments)).content[0].text

            assert "failed" in await call("read_document", name="a")  # The connection is cut.
            assert await call("read_customer", customer_id="C-1001") == "ok"
            assert "failed" in await call("read_config")  # The server forgot the session.
            assert await call("read_config") == "ok"
            # The marks from before both problems still count.
            assert "Blocked by Bufferstop" in await call("send_email", to="a@example.com", body="x")

    with faulty("sessions") as port:
        started = time.monotonic()
        asyncio.run(asyncio.wait_for(scenario(port), 25))
        # The server never answers the goodbye, and that must not delay the exit.
        assert time.monotonic() - started < 15


def test_huge_answers_are_refused_and_the_gateway_goes_on(tmp_path: Path) -> None:
    async def scenario(port: int) -> None:
        args = ["-m", "bufferstop.main", "--policy", str(ROOT / "policies/default.yaml")]
        args += ["--audit-log", str(tmp_path / "audit.jsonl")]
        args += ["--url", f"http://127.0.0.1:{port}/mcp"]
        async with Client(StdioServerParameters(command=sys.executable, args=args)) as agent:
            answers = [(await agent.call_tool("read_config", {})).content[0].text for _ in range(3)]
        # The first is never read to the end. The second is, and the policy then withholds it.
        assert "failed" in answers[0]
        assert "the limit is 200,000" in answers[1]
        assert answers[2] == "ok"

    with faulty("huge") as port:
        asyncio.run(asyncio.wait_for(scenario(port), 25))


@pytest.mark.parametrize("mode", ["malformed", "version"])
def test_malformed_handshake_is_reported_without_quoting_it(tmp_path: Path, mode: str) -> None:
    with faulty(mode) as port:
        url = f"http://127.0.0.1:{port}/mcp"
        for options in ([], ["--tools-lock", "x.json", "--update-lock"]):
            done = run(tmp_path, "--url", url, *options)
            assert done.returncode == 2 and "bufferstop: the tool server" in done.stderr
            assert "Traceback" not in done.stderr and "SECRETBODY" not in done.stderr
