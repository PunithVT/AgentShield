"""Sends log entries to a monitoring system, as OpenTelemetry logs over HTTP with JSON.

A copy is sent in the background, and a monitoring system that is down never holds up or blocks a
call. The audit log stays the complete record: an entry that could not be sent is a gap in `seq`.
"""

import logging
import queue
import threading
import time
from collections.abc import Callable, Mapping
from datetime import datetime
from importlib.metadata import version
from typing import Any
from urllib.parse import unquote

import httpx2

from bufferstop.api_client import check_url
from bufferstop.models import Action
from bufferstop.tokens import ConfigError
from bufferstop.watch import WOULD_ASK, WOULD_CHANGE, WOULD_DENY

HEADERS = "OTEL_EXPORTER_OTLP_HEADERS"  # The name that OpenTelemetry tools use.
MAX_WAITING = 10_000
MAX_BATCH = 500
BATCH_DELAY = 1.0
REQUEST_TIMEOUT = 10.0
CLOSE_TIMEOUT = 1.5  # Many agents stop a tool server that takes more than two seconds to exit.
RETRY_DELAYS = (1.0, 60.0)  # The first, and the longest. Each is twice the one before it.
_RETRY_STATUS = {429, 502, 503, 504}
_INFO, _WARN = (9, "INFO"), (13, "WARN")

Emit = Callable[[dict[str, Any]], None]

logger = logging.getLogger(__name__)


def read_headers(env: Mapping[str, str]) -> dict[str, str]:
    """Parse `name=value,name=value`, with special characters in values as %XX."""
    headers = {}
    for part in filter(None, (part.strip() for part in env.get(HEADERS, "").split(","))):
        name, found, value = part.partition("=")
        name, value = name.strip(), unquote(value.strip())
        valid = name.replace("-", "").replace("_", "").isalnum() and name.isascii()
        if not (found and valid and value.isascii() and value.isprintable()):
            # Without the value, which is often a password.
            raise ConfigError(f"{HEADERS} must look like name=value,name=value")
        headers[name] = value
    return headers


class Exporter:
    """Starts a thread that sends what `add` was given, until `close`."""

    def __init__(
        self,
        endpoint: str,
        headers: Mapping[str, str],
        transport: httpx2.BaseTransport | None = None,
    ) -> None:
        url, loopback = check_url(endpoint, "the --otlp-endpoint URL")
        self._url = str(url).rstrip("/") + "/v1/logs"
        self._http = httpx2.Client(
            headers=dict(headers),
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
            # A proxy set in the environment must not see loopback traffic.
            trust_env=not loopback,
            transport=transport,
        )
        self._waiting: queue.Queue[dict[str, Any]] = queue.Queue(MAX_WAITING)
        self._closing = threading.Event()
        self._working = True
        self._full = False
        # A daemon, so that a monitoring system that does not answer cannot keep the program open.
        self._thread = threading.Thread(target=self._run, name="bufferstop-export", daemon=True)
        self._thread.start()

    def add(self, entry: dict[str, Any]) -> None:
        """Never waits and never raises."""
        try:
            self._waiting.put_nowait(entry)
            self._full = False
        except queue.Full:
            if not self._full:
                logger.warning("Too many log entries wait for the monitoring system; skipping some")
            self._full = True

    def close(self) -> None:
        """Send what is left, but only wait a moment for it."""
        self._closing.set()
        self._thread.join(CLOSE_TIMEOUT)

    def _run(self) -> None:
        with self._http:
            while batch := self._next_batch():
                try:
                    self._send(batch)
                except Exception as exc:
                    self._report(False, f"{type(exc).__name__}, entries were skipped")

    def _next_batch(self) -> list[dict[str, Any]]:
        """Wait for entries. An empty list means that the program is closing."""
        batch: list[dict[str, Any]] = []
        deadline = 0.0
        while len(batch) < MAX_BATCH:
            closing = self._closing.is_set()
            wait = 0.2 if not batch else min(0.2, deadline - time.monotonic())
            try:
                batch.append(self._waiting.get(timeout=0 if closing else max(wait, 0)))
            except queue.Empty:
                if closing or (batch and time.monotonic() >= deadline):
                    break
                continue
            if len(batch) == 1:
                deadline = time.monotonic() + BATCH_DELAY
        return batch

    def _send(self, batch: list[dict[str, Any]]) -> None:
        body = to_otlp(batch)
        delay, longest = RETRY_DELAYS
        while True:
            last_try = self._closing.is_set()
            problem = self._post(body)
            if problem is None or last_try:
                return
            self._report(False, f"{problem}, trying again")
            self._closing.wait(delay)
            delay = min(delay * 2, longest)

    def _post(self, body: dict[str, Any]) -> str | None:
        """Return why to try again, or None if that would not help or is not needed."""
        try:
            response = self._http.post(self._url, json=body)
        except httpx2.HTTPError as exc:
            return type(exc).__name__
        if response.status_code in _RETRY_STATUS:
            return f"status {response.status_code}"
        if not response.is_success:
            self._report(False, f"status {response.status_code}, entries were skipped")
        else:
            self._report(True, "")
        return None

    def _report(self, working: bool, problem: str) -> None:
        """Log only changes, so that a long outage does not fill the terminal."""
        if working and not self._working:
            logger.warning("Sending log entries to the monitoring system works again")
        elif not working and self._working:
            logger.warning("Could not send log entries to the monitoring system (%s)", problem)
        self._working = working


def to_otlp(entries: list[dict[str, Any]]) -> dict[str, Any]:
    service = {"service.name": "bufferstop", "service.version": version("bufferstop")}
    scope = {"name": "bufferstop.audit"}
    records = [_record(entry) for entry in entries]
    return {
        "resourceLogs": [
            {
                "resource": {"attributes": _attributes(service)},
                "scopeLogs": [{"scope": scope, "logRecords": records}],
            }
        ]
    }


def _record(entry: dict[str, Any]) -> dict[str, Any]:
    watched = entry["rule"].startswith((WOULD_DENY, WOULD_ASK, WOULD_CHANGE))
    number, text = _INFO if entry["action"] == Action.ALLOW and not watched else _WARN
    # Seconds and microseconds apart, because a float cannot hold nanoseconds.
    at = datetime.fromisoformat(entry["time"])
    nanoseconds = str(int(at.replace(microsecond=0).timestamp()) * 10**9 + at.microsecond * 1000)
    names = ("session", "action", "rule", "mode", "argument_names", "session_labels")
    attributes = {f"bufferstop.{name}": entry[name] for name in names if name in entry}
    if "agent" in entry:
        attributes["gen_ai.agent.name"] = entry["agent"]
    linked = {f"bufferstop.log.{name}": entry[name] for name in ("seq", "hash")}
    return {
        "timeUnixNano": nanoseconds,
        "observedTimeUnixNano": nanoseconds,
        "severityNumber": number,
        "severityText": text,
        "eventName": "bufferstop.decision",
        "body": {"stringValue": f"{entry['action']} {entry['tool']}: {entry['reason']}"},
        "attributes": _attributes({"gen_ai.tool.name": entry["tool"]} | attributes | linked),
    }


def _attributes(values: dict[str, Any]) -> list[dict[str, Any]]:
    return [{"key": key, "value": _value(value)} for key, value in values.items()]


def _value(value: Any) -> dict[str, Any]:
    if isinstance(value, list):
        return {"arrayValue": {"values": [_value(each) for each in value]}}
    if isinstance(value, int):
        return {"intValue": str(value)}  # JSON numbers can lose digits, so the format uses text.
    return {"stringValue": str(value)}
