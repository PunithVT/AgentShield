"""Command line: agentshield --policy policy.yaml -- <tool server command>"""

import argparse
import asyncio
import logging
import os
import sys
from pathlib import Path

from mcp import Client, StdioServerParameters
from mcp.server.stdio import stdio_server

from agentshield.audit import JsonlAuditLog
from agentshield.policy import Policy, PolicyEngine, PolicyError, load_policy
from agentshield.proxy import create_proxy


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agentshield", description="Run an MCP tool server behind a security policy."
    )
    parser.add_argument("--policy", type=Path, required=True, help="YAML policy file")
    parser.add_argument("--audit-log", type=Path, default=Path("agentshield-audit.jsonl"))
    parser.add_argument(
        "--env",
        action="append",
        default=[],
        metavar="NAME",
        help="environment variable to pass to the tool server (repeatable)",
    )
    parser.add_argument("command", nargs="+", help="tool server command, after --")
    args = parser.parse_args(argv)
    missing = [name for name in args.env if name not in os.environ]
    if missing:
        parser.error(f"environment variables not set: {', '.join(missing)}")
    return args


async def _serve(args: argparse.Namespace, policy: Policy, audit: JsonlAuditLog) -> None:
    server = StdioServerParameters(
        command=args.command[0],
        args=args.command[1:],
        env={name: os.environ[name] for name in args.env},
    )
    async with Client(server) as upstream:
        proxy = create_proxy(upstream, PolicyEngine(policy), audit)
        async with stdio_server() as (read, write):
            await proxy.run(read, write, proxy.create_initialization_options())


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    # stdout carries the MCP protocol, so logs must go to stderr.
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    try:
        policy = load_policy(args.policy)
        audit = JsonlAuditLog(args.audit_log)
    except (PolicyError, OSError) as exc:
        print(f"agentshield: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(_serve(args, policy, audit))
    except KeyboardInterrupt:
        return 130
    finally:
        audit.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
