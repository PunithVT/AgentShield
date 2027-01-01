"""Decides whether a value names only destinations that the policy trusts.

Entries are plain text, not regular expressions: `.*@example\\.com` would also match
`attacker@evil.example, a@example.com`. A value in an unusual form is never trusted.
"""

import re
from typing import Any

# One plain address. Left out on purpose: names, lists, and % and !, which can forward mail.
_EMAIL = re.compile(r"[a-z0-9._+'-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.IGNORECASE)
_DOMAIN = re.compile(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+", re.IGNORECASE)
# No user name, backslash or space, which programs read in different ways.
_URL = re.compile(
    r"(https?)://([a-z0-9.-]+)(?::([0-9]{1,5}))?(/[a-z0-9._~:@!$&'()*+,;=%/-]*)?"
    r"(?:[?#][a-z0-9._~:@!$&'()*+,;=%/?#\[\]-]*)?",
    re.IGNORECASE,
)
_PORTS = {"http": "80", "https": "443"}
_UNCLEAR_PATH = re.compile(r"\.\.|//|%(?:2e|2f|5c|25)", re.IGNORECASE)


def check_entry(entry: str) -> None:
    """Raise ValueError for an entry that could not do what it seems to say."""
    if not entry or entry != entry.strip():
        raise ValueError("a trusted destination is empty or has spaces around it")
    if "://" in entry:
        if _URL.fullmatch(entry) is None or "?" in entry or "#" in entry or _path(entry) is None:
            raise ValueError(f"not a plain http(s) address without '?', '#' or '*': {entry}")
    elif entry.startswith("*@"):
        if _DOMAIN.fullmatch(entry[2:]) is None:
            raise ValueError(f"'*@' needs a domain after it: {entry}")
    elif "*" in entry:
        raise ValueError(f"'*' only works as '*@' and a domain: {entry}")


def is_left_out(value: Any) -> bool:
    return value is None or value == "" or value == []


def is_trusted(value: Any, entries: tuple[str, ...]) -> bool:
    """Whether the value, or every item of a list, is trusted."""
    if isinstance(value, list):
        return bool(value) and all(
            isinstance(item, str) and is_trusted(item, entries) for item in value
        )
    return isinstance(value, str) and any(_matches(value, entry) for entry in entries)


def _matches(value: str, entry: str) -> bool:
    if "://" in entry:
        return _is_on_site(value, entry)
    if entry.startswith("*@"):
        email = _EMAIL.fullmatch(value)
        return email is not None and email[1].lower() == entry[2:].lower()
    if _EMAIL.fullmatch(entry):
        return value.isascii() and value.lower() == entry.lower()
    return value == entry


def _is_on_site(value: str, entry: str) -> bool:
    if _site(value) is None or _site(value) != _site(entry):
        return False
    folder = (_path(entry) or "").rstrip("/")
    if not folder:
        return True
    path = _path(value)
    return path is not None and (path == folder or path.startswith(folder + "/"))


def _site(url: str) -> tuple[str, str, str] | None:
    match = _URL.fullmatch(url)
    if match is None:
        return None
    scheme = match[1].lower()
    return scheme, match[2].lower(), match[3] or _PORTS[scheme]


def _path(url: str) -> str | None:
    """The path, or None if a server could read it as a different one."""
    match = _URL.fullmatch(url)
    path = (match[4] or "") if match else ""
    return None if match is None or _UNCLEAR_PATH.search(path) else path
