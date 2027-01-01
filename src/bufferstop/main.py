"""Command line: bufferstop --policy policy.yaml -- <tool server command>"""

import argparse
import asyncio
import logging
import os
import sys
from importlib.metadata import version
from pathlib import Path
from typing import Any
from uuid import uuid4

import httpx2
from mcp import MCPError
from mcp.types import Tool
from pydantic import ValidationError

from bufferstop.api_client import ApiClient, check_url
from bufferstop.approval import MAX_TIMEOUT, MIN_TIMEOUT, ApiApprover, Approver
from bufferstop.audit import ApiAuditLog, AuditLog, JsonlAuditLog
from bufferstop.policy import Policy, PolicyEngine, PolicyError, load_policy
from bufferstop.proxy import create_proxy
from bufferstop.proxy.results import check_description
from bufferstop.proxy.tool_lock import ToolLock, ToolLockError, list_all, load_lock, save_lock
from bufferstop.stop import ApiStop, StopFile, StopSwitch
from bufferstop.text import clean
from bufferstop.tokens import AGENT_TOKEN, GATEWAY_TOKEN, ConfigError, read_token
from bufferstop.transport import (
    LOOPBACK,
    UpstreamError,
    check_sandbox,
    connect_upstream,
    serve_agent,
)

DEFAULT_AUDIT_LOG = Path("bufferstop-audit.jsonl")
_LIST_ERRORS = (UpstreamError, MCPError, httpx2.HTTPError, ToolLockError, ValidationError)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bufferstop", description="Run an MCP tool server behind a security policy."
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {version('bufferstop')}")
    parser.add_argument("--policy", type=Path, required=True, help="YAML policy file")
    parser.add_argument(
        "--audit-log",
        type=Path,
        help=f"audit file, without --api-url (default {DEFAULT_AUDIT_LOG})",
    )
    parser.add_argument(
        "--api-url",
        metavar="URL",
        help=f"send events and approvals to this Bufferstop API, using {GATEWAY_TOKEN}",
    )
    parser.add_argument(
        "--approval-timeout",
        type=_approval_timeout,
        default=120,
        metavar="SECONDS",
        help="how long to wait for a person, with --api-url (default 120)",
    )
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="environment variable to pass to the tool server (repeatable)",
    )
    parser.add_argument(
        "--stop-file",
        type=Path,
        metavar="FILE",
        help="block every call while this file exists",
    )
    parser.add_argument(
        "--tools-lock",
        type=Path,
        metavar="FILE",
        help="block tools that differ from this file",
    )
    parser.add_argument(
        "--update-lock",
        action="store_true",
        help="write the server's current tools to --tools-lock, then exit",
    )
    parser.add_argument(
        "--url", help="connect to a tool server over Streamable HTTP instead of starting one"
    )
    parser.add_argument(
        "--url-token-env",
        metavar="NAME",
        help="environment variable with the bearer token for --url",
    )
    parser.add_argument(
        "--listen",
        type=_port,
        metavar="PORT",
        help=f"serve the agent at http://{LOOPBACK}:PORT/mcp instead of stdio, using {AGENT_TOKEN}",
    )
    parser.add_argument(
        "--sandbox",
        action="store_true",
        help="run the tool server without access to your files or the network (Linux)",
    )
    parser.add_argument(
        "--allow-read",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="file or folder the sandbox may read (repeatable)",
    )
    parser.add_argument(
        "--allow-write",
        type=Path,
        action="append",
        default=[],
        metavar="PATH",
        help="file or folder the sandbox may read and change (repeatable)",
    )
    parser.add_argument(
        "--allow-network", action="store_true", help="let the sandbox use the network"
    )
    parser.add_argument("command", nargs="*", help="tool server command, after --")
    args = parser.parse_args(argv)
    if args.api_url is not None and args.audit_log is not None:
        parser.error("use --audit-log or --api-url, not both")
    if (args.url is None) == (not args.command):
        parser.error("give either a tool server command or --url")
    if args.url is not None and args.env:
        parser.error("--env only works with a tool server command")
    if args.url is None and args.url_token_env is not None:
        parser.error("--url-token-env needs --url")
    if args.sandbox and args.url is not None:
        parser.error("--sandbox only works with a tool server command")
    if not args.sandbox and (args.allow_read or args.allow_write or args.allow_network):
        parser.error("--allow-read, --allow-write and --allow-network need --sandbox")
    if args.update_lock and args.tools_lock is None:
        parser.error("--update-lock needs --tools-lock")
    if args.stop_file is not None and not args.stop_file.parent.is_dir():
        parser.error("the folder of --stop-file does not exist")
    names = [*args.env, *([args.url_token_env] if args.url_token_env is not None else [])]
    if any(name.upper().startswith("BUFFERSTOP_") for name in names):
        parser.error("Bufferstop's own settings cannot be passed to the tool server")
    missing = [name for name in names if name not in os.environ]
    if missing:
        parser.error(f"environment variables not set: {', '.join(missing)}")
    return args


def _port(value: str) -> int:
    port = int(value)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 1 to 65535")
    return port


def _check_connections(args: argparse.Namespace) -> None:
    """Report mistakes before anything is started."""
    writes_file = args.api_url is None and not args.update_lock
    check_sandbox(args, (args.audit_log or DEFAULT_AUDIT_LOG) if writes_file else None)
    if args.url is not None:
        check_url(args.url, "the tool server URL")
    if args.url_token_env is not None:
        token = os.environ[args.url_token_env]
        if not token or not all("!" <= char <= "~" for char in token):
            raise ConfigError(f"{args.url_token_env} must be ASCII characters without spaces")
    if args.listen is not None:
        read_token(os.environ, AGENT_TOKEN)


def _approval_timeout(value: str) -> int:
    seconds = int(value)
    if not MIN_TIMEOUT <= seconds <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be from {MIN_TIMEOUT} to {MAX_TIMEOUT}")
    return seconds


async def _update_lock(args: argparse.Namespace, policy: Policy) -> None:
    engine = PolicyEngine(policy)
    tools: list[Tool] | None = None
    try:
        async with connect_upstream(args) as upstream:
            async with upstream.session() as client:
                listed = await list_all(client)
            tools = [tool for tool in listed if engine.is_visible(tool.name)]
    except* _LIST_ERRORS as failed:  # The client can wrap errors in a group.
        logging.getLogger(__name__).debug("Listing failed", exc_info=failed)
    if tools is None:
        raise ToolLockError("the tool server failed to list its tools")
    save_lock(args.tools_lock, tools)
    print(f"Locked {len(tools)} tools in {args.tools_lock}. Review the file before you use it.")
    for tool in tools:
        if check_description(tool, engine) is not None:
            print(f"Warning: {clean(tool.name)} seems to contain instructions for the agent.")


async def _serve(
    args: argparse.Namespace,
    policy: Policy,
    lock: ToolLock | None,
    audit: AuditLog,
    approver: Approver | None = None,
    switches: tuple[StopSwitch, ...] = (),
) -> None:
    if args.stop_file is not None:
        switches = (*switches, StopFile(args.stop_file))
    async with connect_upstream(args) as upstream:
        proxy = create_proxy(
            upstream, PolicyEngine(policy), audit, approver, lock=lock, switches=switches
        )
        await serve_agent(proxy, args.listen)


async def _serve_with_file(
    args: argparse.Namespace, policy: Policy, lock: ToolLock | None, audit: JsonlAuditLog
) -> None:
    try:
        await _serve(args, policy, lock, audit)
    finally:
        audit.close()


async def _serve_with_api(
    args: argparse.Namespace,
    policy: Policy,
    lock: ToolLock | None,
    client: ApiClient,
    session: str,
) -> None:
    approver = ApiApprover(client, session, args.approval_timeout)
    try:
        audit = ApiAuditLog(client, session)
        await _serve(args, policy, lock, audit, approver, (ApiStop(client),))
    finally:
        await client.close()


def _run_update(args: argparse.Namespace, policy: Policy) -> int:
    try:
        asyncio.run(_update_lock(args, policy))
    except KeyboardInterrupt:
        return 130
    return 0


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # stdout carries the MCP protocol, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    session = uuid4().hex
    try:
        policy = load_policy(args.policy)
        _check_connections(args)
        if args.update_lock:
            return _run_update(args, policy)
        lock = load_lock(args.tools_lock) if args.tools_lock is not None else None
        if args.api_url is not None:
            client = ApiClient(args.api_url, read_token(os.environ, GATEWAY_TOKEN))
            run = _serve_with_api(args, policy, lock, client, session)
        else:
            run = _serve_with_file(
                args, policy, lock, JsonlAuditLog(args.audit_log or DEFAULT_AUDIT_LOG, session)
            )
    except (PolicyError, ToolLockError, ConfigError, OSError) as exc:
        print(f"bufferstop: {exc}", file=sys.stderr)
        return 2
    problem = ""
    try:
        asyncio.run(run)
    except* KeyboardInterrupt:
        return_code = 130
    except* OSError as failed:
        return_code, problem = 2, str(_first(failed))
    except* (UpstreamError, MCPError, httpx2.HTTPError):
        return_code, problem = 2, str(UpstreamError())
    else:
        return_code = 0
    if problem:
        print(f"bufferstop: {problem}", file=sys.stderr)
    return return_code


def _first(group: BaseExceptionGroup[Any]) -> BaseException:
    error = group.exceptions[0]
    return _first(error) if isinstance(error, BaseExceptionGroup) else error


if __name__ == "__main__":
    sys.exit(main())
