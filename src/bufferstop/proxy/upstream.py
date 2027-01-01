"""What the proxy needs from its connections to the real tool servers."""

from collections.abc import AsyncIterator, Awaitable, Callable, Container, Mapping
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Protocol

import anyio
from mcp import Client
from mcp.types import CallToolResult, ListToolsResult, Tool

from bufferstop.proxy.questions import Ask, QuestionRouter

ONLY_SERVER = ""  # The name of a server whose tools keep their own names.
SEPARATOR = "__"
_LIST_TIMEOUT = 30
_MAX_PAGES = 100


class ToolClient(Protocol):
    async def list_tools(self, *, cursor: str | None = None) -> ListToolsResult: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


class Upstream(Protocol):
    questions: QuestionRouter | None  # Only if the server may ask something during a call.

    def session(self) -> AbstractAsyncContextManager[ToolClient]:
        """Wait until the server is connected. A call can then be sent without more waiting."""


class DirectUpstream:
    """A connection that stays open as long as the gateway runs."""

    def __init__(self, client: Client, questions: QuestionRouter | None = None) -> None:
        self._client = client
        self.questions = questions

    @asynccontextmanager
    async def session(self) -> AsyncIterator[ToolClient]:
        yield self._client


class ListingError(Exception):
    """A tool server did not give a usable list of its tools."""


class ToolServers:
    """Every tool server behind one gateway.

    With names, each tool is known as `<server>__<tool>`, so two servers can never offer
    the same tool and no server can pass its tool off as another server's.
    """

    def __init__(self, servers: Mapping[str, Upstream]) -> None:
        self._servers = dict(servers)

    @asynccontextmanager
    async def connected(
        self, tool: str
    ) -> AsyncIterator[Callable[[dict[str, Any], Ask | None], Awaitable[CallToolResult]]]:
        """Wait for the tool's server. Yields what sends the call, without more waiting."""
        server, name = self._find(tool)
        upstream = self._servers[server]
        async with upstream.session() as client:

            async def send(arguments: dict[str, Any], ask: Ask | None) -> CallToolResult:
                if upstream.questions is None:
                    return await client.call_tool(name, arguments)
                with upstream.questions.during(ask):
                    return await client.call_tool(name, arguments)

            yield send

    async def list_from(self, tool: str) -> list[Tool]:
        """List the tools of the server that has this tool, or raise."""
        return await self._list(self._find(tool)[0])

    async def list_tools(self) -> tuple[list[Tool], dict[str, Exception]]:
        """List the tools of every server, and the servers that failed to give a list.

        One server that hangs or is down must not take the others away.
        """
        found: dict[str, list[Tool]] = {}
        failed: dict[str, Exception] = {}

        async def ask(server: str) -> None:
            try:
                found[server] = await self._list(server)
            except Exception as exc:
                failed[server] = exc

        async with anyio.create_task_group() as tasks:
            for server in self._servers:
                tasks.start_soon(ask, server)
        # In the order of the servers, not of their answers.
        return [tool for server in self._servers for tool in found.get(server, [])], failed

    def _find(self, tool: str) -> tuple[str, str]:
        found = split_name(tool, self._servers)
        if found is None:
            raise LookupError("no tool server has this tool")
        return found

    async def _list(self, server: str) -> list[Tool]:
        with anyio.fail_after(_LIST_TIMEOUT):
            async with self._servers[server].session() as client:
                tools = await _list_all(client)
        if server == ONLY_SERVER:
            return tools
        return [
            tool.model_copy(update={"name": f"{server}{SEPARATOR}{tool.name}"}) for tool in tools
        ]


def split_name(tool: str, servers: Container[str]) -> tuple[str, str] | None:
    """Return the server and the name that it uses for the tool, or None."""
    if ONLY_SERVER in servers:
        return ONLY_SERVER, tool
    server, separator, name = tool.partition(SEPARATOR)
    return (server, name) if separator and name and server and server in servers else None


async def _list_all(client: ToolClient) -> list[Tool]:
    tools: list[Tool] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = await client.list_tools(cursor=cursor)
        tools += page.tools
        cursor = page.next_cursor
        if cursor is None:
            return tools
    raise ListingError("the tool server lists too many pages of tools")
