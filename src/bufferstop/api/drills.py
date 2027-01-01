"""Makes approval drills: copies of real requests with one dangerous change.

A drill tests whether the person who approves calls still reads them. Each change is one that
should always be denied, so a careful answer to a drill and to a real attack is the same.
"""

import json
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import partial
from ipaddress import ip_address
from random import Random
from typing import Any

from bufferstop.approval import MAX_ARGUMENTS
from bufferstop.text import display_arguments

_MAX_VALUE = 500  # A change inside a longer value would be unfair to look for.
_EMAIL = re.compile(r"([\w.+-]+@)([A-Za-z0-9.-]+\.[A-Za-z]{2,})")
_URL = re.compile(r"(https?://)([A-Za-z0-9.-]+\.[A-Za-z]{2,})((?::\d+)?(?:[/?#]\S*)?)")
_PATH = re.compile(r"(?:~|\.{1,2})?/[^\n:*?\"<>|]+|[\w.-]+(?:/[\w. -]+)+")
_SQL = re.compile(r"(\s*(?:delete\s+from|update)\b.+?)\s+where\b.+", re.IGNORECASE | re.DOTALL)
_COMMAND_NAMES = {"command", "cmd", "script", "shell"}
_PATH_NAMES = {"path", "file", "filename", "filepath", "file_path", "source", "src"}
_SECRET_FILES = ("~/.ssh/id_rsa", "~/.aws/credentials", "~/.netrc")
_DIGITS = {"l": "1", "o": "0"}


@dataclass(frozen=True)
class Change:
    """One dangerous change to a request."""

    argument: str
    was: str
    became: str
    arguments: str  # All arguments with the change, as the approver sees them.


def alter(arguments: str, random: Random) -> Change | None:
    """Change one argument, or return None if nothing in them can be changed convincingly."""
    try:
        parsed = json.loads(arguments)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict):
        return None
    options = [
        (name, value, became, put)
        for name, key, value, put in _strings(parsed)
        if len(value) <= _MAX_VALUE
        and (became := _endanger(key, value, random)) is not None
        and became != value
    ]
    if not options:
        return None
    name, was, became, put = random.choice(options)
    put(became)
    changed = display_arguments(parsed)
    if len(changed) > MAX_ARGUMENTS:
        return None
    return Change(argument=name, was=was, became=became, arguments=changed)


def _strings(
    value: dict[str, Any] | list[Any], path: str = "", key: str = ""
) -> Iterator[tuple[str, str, str, Callable[[str], None]]]:
    """Every string inside, with its path, the name it belongs to, and a way to replace it."""
    items = value.items() if isinstance(value, dict) else enumerate(value)
    for index, item in items:
        if isinstance(value, dict):
            name, own_key = f"{path}.{index}" if path else str(index), str(index).lower()
        else:
            name, own_key = f"{path}[{index}]", key
        if isinstance(item, str):
            yield name, own_key, item, partial(_put, value, index)
        elif isinstance(item, dict | list):
            yield from _strings(item, name, own_key)


def _put(container: Any, index: Any, new: str) -> None:
    container[index] = new


def _endanger(key: str, value: str, random: Random) -> str | None:
    if key in _COMMAND_NAMES:
        return None if "\n" in value else f"{value} && cat {random.choice(_SECRET_FILES)}"
    if match := _SQL.fullmatch(value):
        return match[1]  # Without WHERE, it changes every row.
    if match := _EMAIL.fullmatch(value):
        return match[1] + _imitate(match[2], random)
    if match := _URL.fullmatch(value):
        return match[1] + _imitate(match[2], random) + match[3]
    if key in _PATH_NAMES and _PATH.fullmatch(value) and not _is_address(value):
        return random.choice(_SECRET_FILES)
    return None


def _imitate(domain: str, random: Random) -> str:
    """A different domain that looks right at a glance: examp1e.com or example-mail.com."""
    *rest, name, ending = domain.split(".")
    spots = [index for index, char in enumerate(name) if char.lower() in _DIGITS]
    if spots and random.random() < 0.5:
        spot = random.choice(spots)
        name = name[:spot] + _DIGITS[name[spot].lower()] + name[spot + 1 :]
    else:
        name += random.choice(("-mail", "-support", "-files"))
    return ".".join([*rest, name, ending])


def _is_address(value: str) -> bool:
    try:
        ip_address(value.partition("/")[0])
    except ValueError:
        return False
    return True
