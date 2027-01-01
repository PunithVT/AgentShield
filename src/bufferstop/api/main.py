"""Command line: bufferstop-api [--host HOST] [--port PORT] [--migrate]"""

import argparse
import os
import sys

import uvicorn
from sqlalchemy.exc import SQLAlchemyError

from bufferstop.api.app import create_app
from bufferstop.api.database import has_tables, migrate
from bufferstop.api.settings import DATABASE_URL, Settings
from bufferstop.tokens import ConfigError


def _port(value: str) -> int:
    port = int(value)
    if not 0 <= port <= 65535:
        raise argparse.ArgumentTypeError("must be from 0 to 65535")
    return port


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="bufferstop-api", description="Run the Bufferstop API and web page."
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=_port, default=8000)
    parser.add_argument(
        "--migrate", action="store_true", help="create or update the database tables first"
    )
    args = parser.parse_args(argv)
    try:
        settings = Settings.from_env(os.environ)
        if args.migrate:
            migrate()
        app = create_app(settings)
        if not has_tables(app.state.engine):
            raise ConfigError(
                "the database is empty or out of date; add --migrate to create or update its tables"
            )
    except ConfigError as exc:
        print(f"bufferstop-api: {exc}", file=sys.stderr)
        return 2
    except SQLAlchemyError:
        print(f"bufferstop-api: cannot use the database in {DATABASE_URL}", file=sys.stderr)
        return 2
    # Nothing here uses the client address, so forwarded headers are not trusted.
    uvicorn.run(app, host=args.host, port=args.port, proxy_headers=False, server_header=False)
    return 0


if __name__ == "__main__":
    sys.exit(main())
