"""Audit log. Records argument names but never values, which may be secret."""

import json
import os
from datetime import UTC, datetime
from pathlib import Path
from typing import Protocol
from uuid import uuid4

from agentshield.models import Decision, Label, ToolCall


class AuditLog(Protocol):
    def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        """Store a decision, or raise. The proxy denies the call if this raises."""


class JsonlAuditLog:
    """Appends one JSON object per decision to a file only the owner can read."""

    def __init__(self, path: Path) -> None:
        self._session = uuid4().hex
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        self._file = os.fdopen(fd, "a", encoding="utf-8")

    def write(self, call: ToolCall, decision: Decision, seen: frozenset[Label]) -> None:
        event = {
            "time": datetime.now(UTC).isoformat(),
            "session": self._session,
            "tool": call.name,
            "argument_names": sorted(call.arguments),
            "action": decision.action,
            "rule": decision.rule,
            "reason": decision.reason,
            "session_labels": sorted(seen),
        }
        self._file.write(json.dumps(event) + "\n")
        self._file.flush()

    def close(self) -> None:
        self._file.close()
