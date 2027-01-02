"""Several tool servers behind one gateway, which remembers what the agent saw from each."""

import asyncio
import json
import os
import shutil
import subprocess
import sys
from collections.abc import Awaitable, Callable
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any

import pytest
import yaml
from mcp import Client, MCPError, StdioServerParameters
from mcp.server.lowlevel import Server
from mcp.types import CallToolResult, ListToolsResult, TextContent, Tool

from bufferstop import transport
from bufferstop.models import Decision, Label, ToolCall
from bufferstop.policy import Policy, PolicyEngine
from bufferstop.proxy import create_proxy, upstream
from bufferstop.proxy.tool_lock import ToolLock, describe
from bufferstop.proxy.upstream import DirectUpstream, ToolServers
from bufferstop.sandbox import Sandbox
from bufferstop.servers import ServerConfig, load_servers
from bufferstop.tokens import ConfigError
from bufferstop.transport import check_servers, connect_servers

POLICY = {
    "version": 1,
    "tools": {
        "web__read": {"action": "allow", "labels": ["untrusted"]},
        "crm__read": {"action": "allow", "labels": ["private"]},
        "mail__send": {"action": "allow", "labels": ["external"]},
    },
}


class Log:
    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        pass


class Backend:
    """A tool server that the test can break."""

    def __init__(self, name: str, *tools: str) -> None:
        self.name = name
        self.tools = [Tool(name=tool, input_schema={"type": "object"}) for tool in tools]
        self.ran: list[str] = []
        self.hang = self.broken = False

    async def list_tools(self, *_: Any) -> ListToolsResult:
        if self.hang:
            await asyncio.sleep(60)
        if self.broken:
            raise MCPError(-32000, "broken")
        return ListToolsResult(tools=self.tools)

    async def call_tool(self, _: Any, params: Any) -> CallToolResult:
        self.ran.append(params.name)
        return CallToolResult(content=[TextContent(type="text", text=f"from {self.name}")])


Backends = dict[str, Backend]


def play(
    scenario: Callable[[Client, Backends], Awaitable[None]], lock: ToolLock | None = None
) -> None:
    async def go() -> None:
        backends = {
            "web": Backend("web", "read", "crm__read"),
            "crm": Backend("crm", "read"),
            "mail": Backend("mail", "send"),
        }
        async with AsyncExitStack() as stack:
            connected = {}
            for name, backend in backends.items():
                server: Server[Any] = Server(
                    name, on_list_tools=backend.list_tools, on_call_tool=backend.call_tool
                )
                client = await stack.enter_async_context(Client(server))
                connected[name] = DirectUpstream(client)
            engine = PolicyEngine(Policy.model_validate(POLICY))
            proxy = create_proxy(ToolServers(connected), engine, Log(), lock=lock)
            await scenario(await stack.enter_async_context(Client(proxy)), backends)

    asyncio.run(asyncio.wait_for(go(), 10))


async def names(agent: Client) -> list[str]:
    return [tool.name for tool in (await agent.list_tools()).tools]


async def call(agent: Client, tool: str) -> str:
    text: str = (await agent.call_tool(tool, {})).content[0].text
    return text


def test_attack_split_across_servers_is_blocked() -> None:
    async def scenario(agent: Client, backends: Backends) -> None:
        assert await call(agent, "mail__send") == "from mail"
        assert await call(agent, "web__read") == "from web"
        assert await call(agent, "crm__read") == "from crm"
        assert "Blocked by Bufferstop" in await call(agent, "mail__send")
        assert backends["mail"].ran == ["send"]

    play(scenario)


def test_a_server_cannot_offer_a_tool_as_another_server() -> None:
    async def scenario(agent: Client, backends: Backends) -> None:
        # The web server also lists "crm__read". The policy does not allow web__crm__read.
        assert await names(agent) == ["web__read", "crm__read", "mail__send"]
        assert await call(agent, "crm__read") == "from crm"
        for tool in ("read", "web__crm__read", "other__read", "__read", "web__"):
            assert "not in the policy" in await call(agent, tool)
        assert backends["web"].ran == []

    play(scenario)


@pytest.mark.parametrize("how", ["hang", "broken"])
def test_one_bad_server_does_not_take_the_others_away(
    how: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(upstream, "_LIST_TIMEOUT", 0.2)

    async def scenario(agent: Client, backends: Backends) -> None:
        setattr(backends["web"], how, True)
        assert await names(agent) == ["crm__read", "mail__send"]
        assert await call(agent, "crm__read") == "from crm"
        setattr(backends["web"], how, False)
        assert "web__read" in await names(agent)

    play(scenario)


def test_list_fails_when_no_server_answers() -> None:
    async def scenario(agent: Client, backends: Backends) -> None:
        for backend in backends.values():
            backend.broken = True
        with pytest.raises(MCPError):
            await agent.list_tools()

    play(scenario)


def test_lock_asks_only_the_server_of_the_tool() -> None:
    def tool(name: str) -> dict[str, Any]:
        return describe(Tool(name=name, input_schema={"type": "object"}))

    async def scenario(agent: Client, backends: Backends) -> None:
        backends["web"].broken = True
        assert await call(agent, "crm__read") == "from crm"
        assert "security check failed" in await call(agent, "web__read")
        # The server was only down, so its tool is not blocked for good.
        backends["web"].broken = False
        assert await call(agent, "web__read") == "from web"
        assert "not in the lock file" in await call(agent, "mail__send")

    play(scenario, lock=ToolLock({name: tool(name) for name in ("web__read", "crm__read")}))


SERVER = """
import os, sys
from mcp.server.mcpserver import MCPServer
server = MCPServer("tools")
@server.tool()
def read() -> str:
    return os.environ.get("CRM_KEY", "no key")
@server.tool()
def send() -> str:
    os._exit(1)
server.run()
"""


def write_files(folder: Path, servers: dict[str, Any]) -> list[str]:
    (folder / "policy.yaml").write_text(yaml.safe_dump(POLICY))
    (folder / "servers.yaml").write_text(
        yaml.safe_dump({"version": 1, "servers": servers}, sort_keys=False)
    )
    (folder / "server.py").write_text(SERVER)
    command = ["-m", "bufferstop.main", "--policy", str(folder / "policy.yaml")]
    return [*command, "--servers", str(folder / "servers.yaml")]


def test_real_servers_from_a_file(tmp_path: Path) -> None:
    start = {"command": [sys.executable, str(tmp_path / "server.py")]}
    servers = {"web": start, "crm": start | {"env": ["CRM_KEY"]}, "mail": start}
    args = write_files(tmp_path, servers)
    args += ["--audit-log", str(tmp_path / "audit.jsonl")]

    async def go() -> None:
        env = {**os.environ, "CRM_KEY": "for the crm"}
        params = StdioServerParameters(command=sys.executable, args=args, env=env)
        async with Client(params) as agent:
            assert await names(agent) == ["web__read", "crm__read", "mail__send"]
            assert "failed to complete" in await call(agent, "mail__send")  # It ends itself.
            # Each server gets only its own settings, and the others still work.
            assert await call(agent, "web__read") == "no key"
            assert await call(agent, "crm__read") == "for the crm"
            assert "Blocked by Bufferstop" in await call(agent, "mail__send")

    asyncio.run(asyncio.wait_for(go(), 40))
    events = [json.loads(line) for line in (tmp_path / "audit.jsonl").read_text().splitlines()]
    assert [event["rule"] for event in events][-1] == "data_flow"
    assert len({event["session"] for event in events}) == 1


def run(args: list[str], folder: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603
        [sys.executable, *args], capture_output=True, text=True, timeout=40, cwd=folder
    )


def test_lock_and_start_need_every_server(tmp_path: Path) -> None:
    good = {"command": [sys.executable, str(tmp_path / "server.py")]}
    lock = ["--tools-lock", "lock.json", "--update-lock"]
    done = run(
        [*write_files(tmp_path, dict.fromkeys(("web", "crm", "mail"), good)), *lock], tmp_path
    )
    assert done.returncode == 0, done.stderr
    locked = json.loads((tmp_path / "lock.json").read_text())["tools"]
    assert set(locked) == set(POLICY["tools"])

    bad = {"command": [sys.executable, "-c", "raise SystemExit(1)"]}
    args = write_files(tmp_path, {"web": good, "crm": bad, "mail": good})
    for options in ([], lock):
        done = run([*args, *options], tmp_path)
        assert done.returncode == 2 and "'crm' did not answer" in done.stderr
        assert "Traceback" not in done.stderr
    assert json.loads((tmp_path / "lock.json").read_text())["tools"] == locked


COMMAND = {"command": ["cmd"]}


@pytest.mark.parametrize(
    ("servers", "message"),
    [
        ({}, "at least 1"),
        ({"a_b": COMMAND}, "pattern"),
        ({"Web": COMMAND}, "pattern"),
        ({"x" * 21: COMMAND}, "pattern"),
        ({"web": {}}, "either a command or a url"),
        ({"web": COMMAND | {"url": "https://a.example/mcp"}}, "either a command or a url"),
        ({"web": {"command": "cmd"}}, "valid tuple"),
        ({"web": COMMAND | {"token_env": "X"}}, "needs a url"),
        ({"web": {"url": "https://a.example", "sandbox": {}}}, "only work with a command"),
        ({"web": COMMAND | {"sandbox": None}}, "sandbox is empty"),
        ({"web": COMMAND | {"sandboxed": True}}, "Extra inputs"),
    ],
)
def test_bad_server_files_are_refused(
    servers: dict[str, Any], message: str, tmp_path: Path
) -> None:
    path = tmp_path / "servers.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "servers": servers}, sort_keys=False))
    with pytest.raises(ConfigError, match=message):
        load_servers(path)


@pytest.mark.parametrize(
    ("server", "message"),
    [
        ({"env": ["NOT_SET_ANYWHERE"]}, "server 'crm': environment variables not set"),
        ({"env": ["BUFFERSTOP_AGENT_TOKEN"]}, "cannot be passed"),
        ({"command": [], "url": "http://a.example/mcp"}, "https"),
    ],
)
def test_mistakes_name_the_server(server: dict[str, Any], message: str, tmp_path: Path) -> None:
    servers = dict.fromkeys(("web", "mail"), COMMAND) | {"crm": COMMAND | server}
    done = run(write_files(tmp_path, servers), tmp_path)
    assert done.returncode == 2 and message in done.stderr and "Traceback" not in done.stderr


def test_policy_must_name_a_server_for_each_tool(tmp_path: Path) -> None:
    done = run(write_files(tmp_path, {"web": COMMAND, "mail": COMMAND}), tmp_path)
    assert done.returncode == 2 and "'crm__read', which belongs to no server" in done.stderr


def test_slow_server_is_named(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(transport, "_SLOW", 0.2)
    slow = ServerConfig((sys.executable, "-c", "import time; time.sleep(60)"))

    async def go() -> None:
        async with connect_servers({"crm": slow}):
            raise AssertionError("connected")

    with pytest.raises(TimeoutError):
        asyncio.run(asyncio.wait_for(go(), 1))
    assert "Still waiting for the tool server 'crm'" in caplog.text


def test_home_folder_is_expanded(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(tmp_path))
    server = {"command": ["~/run", "a~/b"], "sandbox": {"read": ["~/notes"]}}
    path = tmp_path / "servers.yaml"
    path.write_text(yaml.safe_dump({"version": 1, "servers": {"web": server}}))
    web = load_servers(path)["web"]
    assert web.command == (f"{tmp_path}/run", "a~/b")  # Windows takes both kinds of slash.
    assert web.sandbox == Sandbox(read=(tmp_path / "notes",))


@pytest.mark.skipif(sys.platform == "win32", reason="the sandbox needs Linux")
def test_a_sandboxed_server_cannot_take_over_another(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    which = shutil.which
    monkeypatch.setattr(
        shutil, "which", lambda name: "/usr/bin/bwrap" if name == "bwrap" else which(name)
    )
    shared, code = tmp_path / "shared", tmp_path / "code"
    for folder in (shared / "inner", code):
        folder.mkdir(parents=True)
    (code / "crm.py").touch()
    writer = ServerConfig(("cmd",), sandbox=Sandbox(write=(shared,)))

    def check(other: ServerConfig, first: ServerConfig = writer) -> None:
        check_servers({"web": first, "crm": other}, [tmp_path / "servers.yaml"])

    # Both may use the same folder, but not a path that the first could replace with a link.
    check(ServerConfig(("cmd",), sandbox=Sandbox(read=(shared,))))
    with pytest.raises(ConfigError, match="server 'web': write must not hold"):
        check(ServerConfig(("cmd",), sandbox=Sandbox(read=(shared / "inner",))))

    started = ServerConfig(("python", str(code / "crm.py")))
    check(started)
    with pytest.raises(ConfigError, match="starts another server"):
        check(started, ServerConfig(("cmd",), sandbox=Sandbox(write=(code,))))
    (shared / "crm.py").hardlink_to(code / "crm.py")
    with pytest.raises(ConfigError, match="starts another server"):
        check(started)
    with pytest.raises(ConfigError, match="servers.yaml"):
        check(started, ServerConfig(("cmd",), sandbox=Sandbox(write=(tmp_path,))))
