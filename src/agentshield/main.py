"""Command line: agentshield --policy policy.yaml -- <tool server command>"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path
from uuid import uuid4

from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server

from agentshield.api_client import ApiClient
from agentshield.approval import MAX_TIMEOUT, MIN_TIMEOUT, ApiApprover, Approver
from agentshield.audit import ApiAuditLog, AuditLog, JsonlAuditLog
from agentshield.policy import Policy, PolicyEngine, PolicyError, load_policy
from agentshield.proxy import create_proxy
from agentshield.tokens import GATEWAY_TOKEN, ConfigError, read_token

DEFAULT_AUDIT_LOG = Path("agentshield-audit.jsonl")


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agentshield", description="Run an MCP tool server behind a security policy."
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
        help=f"send events and approvals to this AgentShield API, using {GATEWAY_TOKEN}",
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
    parser.add_argument("command", nargs="+", help="tool server command, after --")
    args = parser.parse_args(argv)
    if args.api_url is not None and args.audit_log is not None:
        parser.error("use --audit-log or --api-url, not both")
    if any(name.upper().startswith("AGENTSHIELD_") for name in args.env):
        parser.error("AgentShield's own settings cannot be passed to the tool server")
    missing = [name for name in args.env if name not in os.environ]
    if missing:
        parser.error(f"environment variables not set: {', '.join(missing)}")
    return args


def _approval_timeout(value: str) -> int:
    seconds = int(value)
    if not MIN_TIMEOUT <= seconds <= MAX_TIMEOUT:
        raise argparse.ArgumentTypeError(f"must be from {MIN_TIMEOUT} to {MAX_TIMEOUT}")
    return seconds


async def _serve(
    args: argparse.Namespace, policy: Policy, audit: AuditLog, approver: Approver | None
) -> None:
    server = StdioServerParameters(
        command=args.command[0],
        args=args.command[1:],
        env={name: os.environ[name] for name in args.env},
    )
    async with Client(server) as upstream:
        proxy = create_proxy(upstream, PolicyEngine(policy), audit, approver)
        async with stdio_server() as (read, write):
            await proxy.run(read, write, proxy.create_initialization_options())


async def _serve_with_file(args: argparse.Namespace, policy: Policy, audit: JsonlAuditLog) -> None:
    try:
        await _serve(args, policy, audit, None)
    finally:
        audit.close()


async def _serve_with_api(
    args: argparse.Namespace, policy: Policy, client: ApiClient, session: str
) -> None:
    approver = ApiApprover(client, session, args.approval_timeout)
    try:
        await _serve(args, policy, ApiAuditLog(client, session), approver)
    finally:
        await client.close()


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # stdout carries the MCP protocol, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    session = uuid4().hex
    try:
        policy = load_policy(args.policy)
        if args.api_url is not None:
            client = ApiClient(args.api_url, read_token(os.environ, GATEWAY_TOKEN))
            run = _serve_with_api(args, policy, client, session)
        else:
            run = _serve_with_file(
                args, policy, JsonlAuditLog(args.audit_log or DEFAULT_AUDIT_LOG, session)
            )
    except (PolicyError, ConfigError, OSError) as exc:
        print(f"agentshield: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(run)
    except KeyboardInterrupt:
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
