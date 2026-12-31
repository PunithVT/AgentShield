"""Notices when a tool server changes a tool after it was reviewed.

A server can show harmless tools at first and swap in poisoned descriptions later.
"""

import json
from pathlib import Path
from typing import Any, Literal, Protocol

from mcp.types import CallToolResult, ListToolsResult, Tool
from pydantic import BaseModel, ConfigDict, ValidationError

_MAX_PAGES = 100


class Upstream(Protocol):
    """The connection to the real tool server, such as an MCP client."""

    async def list_tools(self, *, cursor: str | None = None) -> ListToolsResult: ...

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult: ...


class ToolLockError(Exception):
    """The lock file is missing or invalid, or the tools cannot be locked."""


class _LockFile(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1] = 1
    tools: dict[str, dict[str, Any]]


class ToolLock:
    """Compares each tool with the lock file, or else with its first appearance."""

    def __init__(self, tools: dict[str, dict[str, Any]] | None = None) -> None:
        self.strict = tools is not None
        self._expected = dict(tools or {})
        self._checked: set[str] = set()

    def has_checked(self, name: str) -> bool:
        return name in self._checked

    def check(self, tool: Tool) -> str | None:
        """Return what is wrong with the tool, or None."""
        self._checked.add(tool.name)
        definition = describe(tool)
        if not self.strict:
            expected = self._expected.setdefault(tool.name, definition)
            return None if definition == expected else "The tool changed during the session."
        if tool.name not in self._expected:
            return "The tool is not in the lock file."
        if definition != self._expected[tool.name]:
            return "The tool is different from the lock file."
        return None


def describe(tool: Tool) -> dict[str, Any]:
    """Everything the agent is told about a tool."""
    return tool.model_dump(mode="json", by_alias=True, exclude_none=True)


async def list_all(upstream: Upstream) -> list[Tool]:
    tools: list[Tool] = []
    cursor = None
    for _ in range(_MAX_PAGES):
        page = await upstream.list_tools(cursor=cursor)
        tools += page.tools
        cursor = page.next_cursor
        if cursor is None:
            return tools
    raise ToolLockError("the tool server lists too many pages of tools")


def load_lock(path: Path) -> ToolLock:
    try:
        text = path.read_text(encoding="utf-8")
        data = json.loads(text, object_pairs_hook=_without_duplicates)
        return ToolLock(_LockFile.model_validate(data).tools)
    except (OSError, ValueError, RecursionError, ValidationError) as exc:
        raise ToolLockError(f"cannot load tool lock {path}: {exc}") from exc


def save_lock(path: Path, tools: list[Tool]) -> None:
    definitions: dict[str, dict[str, Any]] = {}
    for tool in tools:
        if definitions.setdefault(tool.name, describe(tool)) != describe(tool):
            raise ToolLockError("the tool server lists the same tool twice, with differences")
    # Non-ASCII text is escaped, so that a reviewer can see hidden characters.
    data = _LockFile(tools=definitions).model_dump()
    text = json.dumps(data, indent=2, sort_keys=True)
    try:
        path.write_text(text + "\n", encoding="utf-8")
    except OSError as exc:
        raise ToolLockError(f"cannot write tool lock {path}: {exc.strerror}") from exc


def _without_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("a key appears twice")
    return data
