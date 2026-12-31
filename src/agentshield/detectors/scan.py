"""Finds and removes secrets and personal data in text and JSON values.

This is a best effort. Encoded, split or unusual values get through, so it adds to
the policy and the data-flow rule and does not replace them.
"""

import unicodedata
from collections.abc import Collection
from enum import StrEnum
from typing import Any

from agentshield.detectors.personal_data import PERSONAL_DATA
from agentshield.detectors.secrets import (
    SECRETS,
    assigned_secrets,
    is_secret_name,
    looks_secret,
)

SECRET_KINDS = frozenset(SECRETS) | {"password"}
PERSONAL_KINDS = frozenset(PERSONAL_DATA)


class Category(StrEnum):
    SECRETS = "secrets"
    PERSONAL_DATA = "personal_data"


def find_in_value(value: Any, kinds: Collection[str]) -> frozenset[str]:
    """Return the kinds found anywhere in a JSON value."""
    return redact_value(value, kinds)[1]


def redact_value(value: Any, kinds: Collection[str]) -> tuple[Any, frozenset[str]]:
    """Return a copy with every finding replaced by a marker, and the kinds found."""
    found: set[str] = set()
    return _redact(value, kinds, found), frozenset(found)


def _redact(value: Any, kinds: Collection[str], found: set[str]) -> Any:
    if isinstance(value, str):
        return _redact_text(value, kinds, found)
    if isinstance(value, dict):
        return {
            _redact(key, kinds, found): _redact_field(key, item, kinds, found)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact(item, kinds, found) for item in value]
    if isinstance(value, int) and not isinstance(value, bool):
        # A card number can be sent as a number. The marker is text, so a strict
        # output schema will reject the result, which is the safe outcome.
        text = _redact_text(str(value), kinds, found)
        return value if text == str(value) else text
    return value


def _redact_field(key: Any, value: Any, kinds: Collection[str], found: set[str]) -> Any:
    named = isinstance(key, str) and "password" in kinds and is_secret_name(key)
    if named and isinstance(value, str) and looks_secret(value):
        found.add("password")
        return _marker("password")
    return _redact(value, kinds, found)


def _redact_text(text: str, kinds: Collection[str], found: set[str]) -> str:
    folded, positions = _fold(text)
    spans = sorted(_spans(folded, kinds))
    if not spans:
        return text
    parts, end = [], 0
    for start, stop, kind in spans:
        found.add(kind)
        if positions is not None:
            start, stop = positions[start], positions[stop - 1] + 1
        if start >= end:
            parts += [text[end:start], _marker(kind)]
        end = max(end, stop)
    return "".join([*parts, text[end:]])


def _spans(text: str, kinds: Collection[str]) -> list[tuple[int, int, str]]:
    spans = []
    for kind, pattern in SECRETS.items():
        if kind in kinds:
            spans += [(*m.span(m.lastindex or 0), kind) for m in pattern.finditer(text)]
    if "password" in kinds:
        spans += [(*span, "password") for span in assigned_secrets(text)]
    for kind, (pattern, is_valid) in PERSONAL_DATA.items():
        if kind in kinds:
            spans += [(*m.span(), kind) for m in pattern.finditer(text) if is_valid(m[0])]
    return spans


def _fold(text: str) -> tuple[str, list[int] | None]:
    """Undo simple disguises: invisible characters, full-width letters, odd spaces.

    Also returns where each character came from, or None if nothing moved.
    """
    if text.isascii():
        return text, None
    chars, positions = [], []
    for position, char in enumerate(text):
        if unicodedata.category(char) == "Cf":
            continue
        plain = unicodedata.normalize("NFKC", char)
        chars.append(plain if len(plain) == 1 else char)
        positions.append(position)
    return "".join(chars), positions


def _marker(kind: str) -> str:
    return f"[removed by AgentShield: {kind}]"
