"""Connections to the tool server and from the agent."""

import argparse
import hmac
import logging
import os
import socket
from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import anyio
import httpx2
import uvicorn
from anyio.abc import TaskGroup, TaskStatus
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.shared.exceptions import ConnectionClosedError, SessionNotFoundError
from mcp.types import CallToolResult, ListToolsResult
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from bufferstop.api_client import check_url
from bufferstop.proxy.tool_lock import Upstream
from bufferstop.tokens import AGENT_TOKEN, read_token

LOOPBACK = "127.0.0.1"


logger = logging.getLogger(__name__)


class UpstreamError(Exception):
    """The tool server could not be reached. The message holds nothing the server sent."""

    def __init__(self) -> None:
        super().__init__("the tool server did not answer or closed the connection")


@asynccontextmanager
async def connect_upstream(args: argparse.Namespace) -> AsyncIterator[Upstream]:
    """Start the tool server as a process, or connect to it over Streamable HTTP."""
    if args.url is None:
        server = StdioServerParameters(
            command=args.command[0],
            args=args.command[1:],
            env={name: os.environ[name] for name in args.env},
        )
        async with _opened(Client(server)) as client:
            yield client
        return
    url, loopback = check_url(args.url, "the tool server URL")
    headers = {}
    if args.url_token_env is not None:
        headers["Authorization"] = f"Bearer {os.environ[args.url_token_env]}"
    async with httpx2.AsyncClient(
        headers=headers,
        timeout=httpx2.Timeout(30, read=300),
        # A proxy set in the environment must not see loopback traffic.
        trust_env=not loopback,
    ) as http:

        def connect() -> Client:
            transport = streamable_http_client(
                str(url),
                http_client=http,
                # A server that ignores the goodbye would otherwise delay the exit for minutes.
                terminate_on_close=False,
                # One failed request must not end the gateway: a restart forgets the session's
                # labels, so a tool server could use that to clear them.
                keep_open_on_network_error=True,
            )
            return Client(transport)

        async with anyio.create_task_group() as tasks:
            upstream = HttpUpstream(connect, tasks)
            await upstream.connect()
            yield upstream
            tasks.cancel_scope.cancel()


class HttpUpstream:
    """Connects again when the server has forgotten the session, for example after a restart.

    The failed call is not repeated, because it may have had an effect. The next one works.
    """

    def __init__(self, connect: Callable[[], Client], tasks: TaskGroup) -> None:
        self._connect = connect
        self._tasks = tasks
        self._lock = anyio.Lock()
        self._current: tuple[Client, anyio.Event] | None = None

    async def list_tools(self, *, cursor: str | None = None) -> ListToolsResult:
        async with self._session() as client:
            return await client.list_tools(cursor=cursor)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        async with self._session() as client:
            return await client.call_tool(name, arguments)

    async def connect(self) -> tuple[Client, anyio.Event]:
        async with self._lock:
            if self._current is None:
                done = anyio.Event()
                self._current = (await self._tasks.start(self._hold, done), done)
            return self._current

    @asynccontextmanager
    async def _session(self) -> AsyncIterator[Client]:
        client, done = await self.connect()
        try:
            yield client
        except (SessionNotFoundError, ConnectionClosedError):
            self._forget(done)
            raise

    def _forget(self, done: anyio.Event) -> None:
        if self._current is not None and self._current[1] is done:
            self._current = None
        done.set()

    async def _hold(self, done: anyio.Event, *, task_status: TaskStatus[Client]) -> None:
        """Keep one connection open. It must be opened and closed by the same task."""
        started = False
        try:
            async with _opened(self._connect()) as client:
                started = True
                task_status.started(client)
                await done.wait()
        except Exception as exc:
            if not started:
                raise
            logger.warning("The connection to the tool server ended (%s)", type(exc).__name__)
            self._forget(done)


@asynccontextmanager
async def _opened(client: Client) -> AsyncIterator[Client]:
    """Like the client's own context, but a failed handshake raises UpstreamError or OSError."""
    async with AsyncExitStack() as stack:
        try:
            opened = await stack.enter_async_context(client)
        except OSError:
            raise
        except Exception:  # Also malformed answers, whose errors quote the server.
            raise UpstreamError from None
        yield opened


async def serve_agent(proxy: Server[Any], port: int | None) -> None:
    if port is None:
        async with stdio_server() as (read, write):
            await proxy.run(read, write, proxy.create_initialization_options())
        return
    app = RequireToken(
        proxy.streamable_http_app(host=LOOPBACK), read_token(os.environ, AGENT_TOKEN)
    )
    # Bound here, so that a port in use is an ordinary error.
    with socket.create_server((LOOPBACK, port)) as listener:
        config = uvicorn.Config(
            app,
            log_level="warning",
            proxy_headers=False,
            server_header=False,
            timeout_graceful_shutdown=5,
        )
        await uvicorn.Server(config).serve(sockets=[listener])


class RequireToken:
    """Refuses every request without the agent's token, before reading its body."""

    def __init__(self, app: ASGIApp, token: str) -> None:
        self._app = app
        self._expected = token.encode()

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan" and not self._is_allowed(scope):
            refused = JSONResponse(
                {"error": "Invalid or missing token"},
                status_code=401,
                headers={"WWW-Authenticate": "Bearer"},
            )
            await refused(scope, receive, send)
            return
        await self._app(scope, receive, send)

    def _is_allowed(self, scope: Scope) -> bool:
        if scope["type"] != "http":
            return False
        given = [value for name, value in scope["headers"] if name == b"authorization"]
        if len(given) != 1:
            return False
        scheme, _, token = given[0].partition(b" ")
        return scheme.lower() == b"bearer" and hmac.compare_digest(token, self._expected)
