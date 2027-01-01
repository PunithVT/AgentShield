"""Try approval drills: can you spot the dangerous request among the normal ones?

Build the page first (see the README), then run:  uv run python examples/approval_drill.py

A scripted agent asks for approval every few seconds, and drills are much more frequent than
in real use. Nothing runs, and all data is fake.
"""

import os
import secrets
import sys
import tempfile
import threading
from pathlib import Path
from random import SystemRandom

import uvicorn

from bufferstop.api import Settings, create_app
from bufferstop.api.app import FRONTEND
from bufferstop.api.database import connect, migrate
from bufferstop.api.schemas import NewApproval
from bufferstop.api.settings import DATABASE_URL
from bufferstop.api.store import Store, TooManyPendingError
from bufferstop.text import display_arguments

PORT = 8010
SECONDS_BETWEEN_REQUESTS = 6
REQUESTS = [
    ("send_email", {"to": "ana@northwind-foods.com", "subject": "Your invoice for May"}),
    ("send_email", {"to": "orders@contoso-labels.com", "subject": "Reorder: 200 labels"}),
    ("run_command", {"command": "npm run build"}),
    ("run_command", {"command": "git push origin release-notes"}),
    ("post_webhook", {"url": "https://hooks.globalpost.com/shipping", "event": "label.created"}),
    ("read_file", {"path": "reports/2026/may-summary.csv"}),
    ("run_sql", {"statement": "DELETE FROM sessions WHERE expires_at < '2026-06-01'"}),
]


def keep_asking(store: Store, stop: threading.Event) -> None:
    random = SystemRandom()
    while not stop.wait(SECONDS_BETWEEN_REQUESTS):
        tool, arguments = random.choice(REQUESTS)
        request = NewApproval(
            session="demo-agent",
            tool=tool,
            arguments=display_arguments(dict(arguments)),
            rule="tool_requires_approval",
            reason="Tool requires human approval.",
            timeout_seconds=120,
        )
        try:
            store.add_approval(request)
        except TooManyPendingError:
            continue  # Nobody is answering.


def main() -> int:
    if not FRONTEND.is_dir():
        print("Build the page first: (cd frontend && npm ci && npm run build)", file=sys.stderr)
        return 2
    with tempfile.TemporaryDirectory() as folder:
        url = f"sqlite:///{Path(folder) / 'drill.db'}"
        os.environ[DATABASE_URL] = url
        migrate()
        operator = secrets.token_urlsafe(32)
        store = Store(connect(url), drill_every=3, drill_delay=(5, 15))
        app = create_app(Settings(secrets.token_urlsafe(32), operator, url), store=store)
        print(f"Open http://127.0.0.1:{PORT} and sign in with this token:\n\n  {operator}\n")
        print("Approve what looks right and deny what does not. Press Ctrl+C to end.", flush=True)
        stop = threading.Event()
        agent = threading.Thread(target=keep_asking, args=(store, stop), daemon=True)
        agent.start()
        try:
            uvicorn.run(app, host="127.0.0.1", port=PORT, log_level="warning")
        finally:
            stop.set()
            agent.join(SECONDS_BETWEEN_REQUESTS)
            score = store.drill_score()
            print(f"\nDrills caught: {score.caught}. Drills missed: {score.missed}.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
