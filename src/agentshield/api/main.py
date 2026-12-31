"""Command line: agentshield-api [--host HOST] [--port PORT]"""

import argparse
import os
import sys

import uvicorn
from sqlalchemy.exc import SQLAlchemyError

from agentshield.api.app import create_app
from agentshield.api.database import has_tables
from agentshield.api.settings import DATABASE_URL, Settings
from agentshield.tokens import ConfigError


def _port(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 0 to 65535")
    return port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentshield-api", description="Run the AgentShield API and web page."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=_port, default=8000)
    args = parser.parse_args(argv)
    try:
        app = create_app(Settings.from_env(os.environ))
        if not has_tables(app.state.engine):
            raise ConfigError(
                'the database has no tables; run "uv run alembic upgrade head" '
                "in a source checkout of AgentShield"
            )
    except ConfigError as exc:
        print(f"agentshield-api: {exc}", file=sys.stderr)
        return 2
    except SQLAlchemyError:
        print(f"agentshield-api: cannot use the database in {DATABASE_URL}", file=sys.stderr)
        return 2
    # Nothing here uses the client address, so forwarded headers are not trusted.
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False, server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
