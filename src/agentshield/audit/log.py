"""Audit logs. They record argument names but never values, which may be secret."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

from agentshield.api_client import ApiClient
from agentshield.models import Decision, Label, ToolCall
from agentshield.text import clean, clean_names


class AuditLog(Protocol):
    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        """Store a decision, or raise. The proxy denies the call if this raises."""


class JsonlAuditLog:
    """Appends one JSON object per decision to a file only the owner can read."""

    def __init__(self, path: Path, session: str) -> None:
        self._session = session
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file = os.fdopen(fd, "a", encoding="utf-8")

    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        event = {"time": datetime.now(UTC).isoformat()}
        event |= _event(self._session, call, decision, seen)
        self._file.write(json.dumps(event) + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()


class ApiAuditLog:
    """Sends each decision to the AgentShield API, which adds the time."""

    def __init__(self, client: ApiClient, session: str) -> None:
        self._client = client
        self._session = session

    async def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        await self._client.post("/api/gateway/events", _event(self._session, call, decision, seen))


def _event(
    session: str, call: ToolCall, decision: Decision, seen: frozenset[Label]
) -> dict[str, Any]:
    return {
        "session": session,
        # The agent chooses these names, so odd ones must not make logging fail.
        "tool": clean(call.name),
        "argument_names": clean_names(call.arguments),
        "action": decision.action,
        "rule": decision.rule,
        "reason": clean(decision.reason, 1000),
        "session_labels": sorted(seen),
    }
