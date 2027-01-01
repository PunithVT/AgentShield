"""Finds links in text that is about to be sent.

Opening a message can load a link by itself, for example an image, and the address can carry
data to whoever owns it. So text with a link may reach more than its recipient. Anything that
could be a link counts, because a wrong match is only as strict as having no trusted recipient.
"""

import re
from collections.abc import Iterator
from html import unescape
from typing import Any

from bufferstop.detectors.fold import fold

_TOP = r"(?:[^\W\d_]{2,}|xn--[a-z0-9-]+)"
_BARE = re.compile(
    rf"""(?<![@\w.-])(?:
        [\w-]+(?:\.[\w-]+)*\.{_TOP}(?:[/?\#]|:\d)   # example.com/page
      | [\w-]+(?:\.[\w-]+)+\.{_TOP}(?![\w-])       # data.example.com
      | \d+(?:\.\d+){{3}}(?:[/?\#]|:\d)             # 192.0.2.1/page
    )""",
    re.VERBOSE | re.IGNORECASE,
)
_FULL = re.compile(r"(?:https?|ftp|wss?):|[/\\]{2}", re.IGNORECASE)
_BREAKS = str.maketrans("", "", "\t\r\n")  # Browsers ignore these inside an address.
_TAG = re.compile(r"<[a-z!/]", re.IGNORECASE)


def has_link(value: Any) -> bool:
    """Look at every string in a JSON value, including the keys."""
    return any(_has_link(text) for text in _strings(value))


def _has_link(text: str) -> bool:
    plain = fold(unescape(text))[0].replace("\u3002", ".")  # A full stop that domains allow.
    return (
        _FULL.search(plain.translate(_BREAKS)) is not None
        or _BARE.search(plain) is not None
        # Styles in HTML can write an address with escapes.
        or ("\\" in plain and _TAG.search(plain) is not None)
    )


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for pair in value.items():
            for item in pair:
                yield from _strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from _strings(item)
