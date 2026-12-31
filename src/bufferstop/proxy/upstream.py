"""What the proxy needs from a connection to the real tool server."""

from collections.abc import AsyncIterator
from contextlib import AbstractAsyncContextManager, asynccontextmanager
from typing import Any, Protocol

from mcp import Client
from mcp.types import CallToolResult, ListToolsResult


class ToolClient(Protocol):
    async def list_tools(self, *, cursor: str | None = None) -> ListToolsResult: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


class Upstream(Protocol):
    def session(self) -> AbstractAsyncContextManager[ToolClient]:
        """Wait until the server is connected. A call can then be sent without more waiting."""


class DirectUpstream:
    """A connection that stays open as long as the gateway runs."""

    def __init__(self, client: Client) -> None:
        self._client = client

    @asynccontextmanager
    async def session(self) -> AsyncIterator[ToolClient]:
        yield self._client
