"""Makes agent-supplied text safe to show to a person and to store."""

import json
import re
import unicodedata
from collections.abc import Iterable
from typing import Any

MAX_NAME = 200
MAX_NAMES = 100
# Simple on purpose, so that two agents cannot have names that look the same.
AGENT_NAME = r"[a-z0-9][a-z0-9-]{0,39}"

# Control, format (bidi and zero-width), surrogate, private-use, unassigned, and
# line and paragraph separators.
_HIDDEN_CATEGORIES = {"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"}
# Characters in other categories that are also drawn as nothing.
_BLANK = {0x034F, 0x115F, 0x1160, 0x17B4, 0x17B5, 0x2800, 0x3164, 0xFFA0}
_BLANK |= {*range(0x180B, 0x1810), *range(0xFE00, 0xFE10), *range(0xE0100, 0xE01F0)}


def escape_hidden(text: str) -> str:
    """Show characters that could disguise the text as \\u escapes."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(json.dumps(char)[1:-1] if _is_hidden(char) else char for char in text)


def display_arguments(arguments: dict[str, Any]) -> str:
    """The arguments as indented JSON, for the person who approves the call."""
    text = json.dumps(arguments, indent=2, ensure_ascii=False)
    # JSON escapes newlines inside strings, so the ones left are only indentation.
    return "\n".join(escape_hidden(line) for line in text.split("\n"))


def clean(text: str, limit: int = MAX_NAME) -> str:
    """Escape and shorten text for the audit log."""
    escaped = escape_hidden(text[: limit + 1])
    return escaped if len(escaped) <= limit else escaped[: limit - 1] + "…"


def is_agent_name(text: str) -> bool:
    return re.fullmatch(AGENT_NAME, text) is not None


def clean_names(names: Iterable[str]) -> list[str]:
    ordered = sorted(names)
    cleaned = [clean(name) for name in ordered[:MAX_NAMES]]
    if len(ordered) > MAX_NAMES:
        cleaned.append(f"… {len(ordered) - MAX_NAMES} more")
    return cleaned


def _is_hidden(char: str) -> bool:
    return unicodedata.category(char) in _HIDDEN_CATEGORIES or ord(char) in _BLANK
