"""Remembers where the agent saw a value, to show it to the person who approves a call.

An address that only appeared in a web page was probably not chosen by the user. This only
informs the approver: a value that the agent put together or rewrote is not found.
"""

import re
from collections import deque
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from mcp.types import CallToolResult, Tool

from bufferstop.detectors.fold import fold, unescape
from bufferstop.models import MAX_ORIGINS, Origin, OriginKind
from bufferstop.text import clean

MAX_TEXT = 2_000_000  # Characters to remember in one session. The oldest are dropped first.
MAX_ENTRY = 500_000
MAX_PARTS = 50
_MIN_LENGTH = 6
_MAX_LENGTH = 200
_LONG = 16  # Plain words this long are unlikely to match by chance.

_ADDRESS = re.compile(
    r"(?P<url>https?://(?P<host>[\w.-]+)[^\s\"'<>]*)|(?<![\w.+-])[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class _Entry:
    number: int
    source: tuple[str, OriginKind, bool] | None  # None for what the agent itself sent.
    text: str


class Origins:
    """What one agent session has read and sent, in order. Kept in memory only."""

    def __init__(self) -> None:
        self._entries: deque[_Entry] = deque()
        self._size = 0
        self._count = 0
        self._described: set[tuple[str, str]] = set()

    def saw_call(self, arguments: dict[str, Any]) -> int:
        """Record what the agent sent. A tool that only repeats it is not its origin."""
        return self._add(None, arguments)

    def saw_result(self, tool: str, result: CallToolResult, *, untrusted: bool) -> None:
        data = result.model_dump(mode="json", by_alias=True, exclude_none=True)
        for item in data["content"]:
            item.pop("data", None)  # Encoded files.
            item.get("resource", {}).pop("blob", None)
        self._add((tool, OriginKind.RESULT, untrusted), data)

    def saw_description(self, tool: Tool, *, untrusted: bool) -> None:
        text = tool.model_dump_json(by_alias=True, exclude_none=True)
        if (tool.name, text) not in self._described:  # Agents list the tools repeatedly.
            self._described.add((tool.name, text))
            self._add((tool.name, OriginKind.DESCRIPTION, untrusted), text)

    def trace(self, arguments: dict[str, Any], before: int) -> list[Origin]:
        """Where the values in a call were seen first, leaving out what the agent sent first."""
        found: list[Origin] = []
        entries = [entry for entry in self._entries if entry.number < before]
        parts = 0
        for name, value in _leaves(arguments):
            for choices in _parts(value):
                parts += 1
                if len(found) >= MAX_ORIGINS or parts > MAX_PARTS:
                    return found
                origin = _first(name, choices, entries)
                if origin is not None and origin not in found:
                    found.append(origin)
        return found

    def _add(self, source: tuple[str, OriginKind, bool] | None, value: Any) -> int:
        self._count += 1
        text = "\n".join(text for _, text in _leaves(value))[:MAX_ENTRY]
        text = _normal(unescape(text))
        self._entries.append(_Entry(self._count, source, text))
        self._size += len(text)
        while self._size > MAX_TEXT:
            self._size -= len(self._entries.popleft().text)
        return self._count


def _first(name: str, choices: list[str], entries: list[_Entry]) -> Origin | None:
    """The first entry with the value, or else with a less exact choice such as its host."""
    for choice in choices:
        wanted = _normal(choice)
        # Whole values only: "ana@example.com" is not in "diana@example.com".
        pattern = re.compile(rf"(?<![\w.+-]){re.escape(wanted)}(?![\w-]|\.\w)")
        for entry in entries:
            if wanted in entry.text and pattern.search(entry.text):
                if entry.source is None:
                    return None
                tool, kind, untrusted = entry.source
                return Origin(
                    argument=clean(name),
                    value=clean(choice),
                    tool=clean(tool),
                    kind=kind,
                    untrusted=untrusted,
                )
    return None


def _parts(value: str) -> Iterator[list[str]]:
    """What to look for in a value, each with less exact choices after it."""
    whole = value.strip()
    if _is_specific(whole):
        match = _ADDRESS.fullmatch(whole)
        if match is None or match["host"] is None:
            yield [whole]
        else:
            yield [whole, match["host"]]
        if match is not None:
            return
    for match in _ADDRESS.finditer(value):
        address = match[0].rstrip(".,;:!?)]}")
        if len(address) <= _MAX_LENGTH:
            yield [address, match["host"]] if match["host"] else [address]


def _is_specific(text: str) -> bool:
    """Whether finding this text somewhere else is unlikely to be a coincidence."""
    if not _MIN_LENGTH <= len(text) <= _MAX_LENGTH or "\n" in text:
        return False
    return len(text) >= _LONG or not text.replace(" ", "").isalpha()


def _leaves(value: Any, path: str = "") -> Iterator[tuple[str, str]]:
    """Every text and number inside a JSON value, with its path."""
    if isinstance(value, str):
        yield path, value
    elif isinstance(value, int | float) and not isinstance(value, bool):
        yield path, str(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            yield from _leaves(item, f"{path}.{key}" if path else str(key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _leaves(item, f"{path}[{index}]")


def _normal(text: str) -> str:
    return fold(text)[0].casefold()
