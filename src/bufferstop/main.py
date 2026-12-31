"""Command line: bufferstop --policy policy.yaml -- <tool server command>"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from typing import Any
from uuid import uuid4

from mcp import Client, MCPError, StdioServerParameters
from mcp.server.stdio import stdio_server
from mcp.types import Tool
from pydantic import ValidationError

from bufferstop.api_client import ApiClient
from bufferstop.approval import MAX_TIMEOUT, MIN_TIMEOUT, ApiApprover, Approver
from bufferstop.audit import ApiAuditLog, AuditLog, JsonlAuditLog
from bufferstop.policy import Policy, PolicyEngine, PolicyError, load_policy
from bufferstop.proxy import create_proxy
from bufferstop.proxy.results import check_description
from bufferstop.proxy.tool_lock import ToolLock, ToolLockError, list_all, load_lock, save_lock
from bufferstop.stop import ApiStop, StopFile, StopSwitch
from bufferstop.text import clean
from bufferstop.tokens import GATEWAY_TOKEN, ConfigError, read_token

DEFAULT_AUDIT_LOG = Path("bufferstop-audit.jsonl")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bufferstop", description="Run an MCP tool server behind a security policy."
    )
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
    parser.add_argument("command", nargs="+", help="tool server command, after --")
    args = parser.parse_args(argv)
    if args.api_url is not None and args.audit_log is not None:
        parser.error("use --audit-log or --api-url, not both")
    if args.update_lock and args.tools_lock is None:
        parser.error("--update-lock needs --tools-lock")
    if args.stop_file is not None and not args.stop_file.parent.is_dir():
        parser.error("the folder of --stop-file does not exist")
    if any(name.upper().startswith("BUFFERSTOP_") for name in args.env):
        parser.error("Bufferstop's own settings cannot be passed to the tool server")
    missing = [name for name in args.env if name not in os.environ]
    if missing:
        parser.error(f"environment variables not set: {', '.join(missing)}")
    return args


def _approval_timeout(value: str) -> int:
    seconds = int(value)
    if not MIN_TIMEOUT <= seconds <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be from {MIN_TIMEOUT} to {MAX_TIMEOUT}")
    return seconds


def _server(args: argparse.Namespace) -> StdioServerParameters:
    return StdioServerParameters(
        command=args.command[0],
        args=args.command[1:],
        env={name: os.environ[name] for name in args.env},
    )


async def _update_lock(args: argparse.Namespace, policy: Policy) -> None:
    engine = PolicyEngine(policy)
    tools: list[Tool] | None = None
    try:
        async with Client(_server(args)) as upstream:
            tools = [tool for tool in await list_all(upstream) if engine.is_visible(tool.name)]
    except* (
        MCPError,
        ToolLockError,
        ValidationError,
    ) as failed:  # The client can wrap errors in a group.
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
    async with Client(_server(args)) as upstream:
        proxy = create_proxy(
            upstream, PolicyEngine(policy), audit, approver, lock=lock, switches=switches
        )
        async with stdio_server() as (read, write):
            await proxy.run(read, write, proxy.create_initialization_options())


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
    except* MCPError:
        return_code, problem = 2, "the tool server did not start or closed the connection"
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
