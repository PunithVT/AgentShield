"""Finds text that looks random, such as a key in a format that has no pattern.

Random identifiers look the same, so a match is only a reason to ask. Keys written only
in lower-case hex are skipped, because they cannot be told apart from ordinary hashes.
"""

import math
import re
from collections import Counter
from itertools import pairwise
from typing import Any

from bufferstop.detectors.fold import fold

_TOKEN = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{20,}+")
# Chosen on Linux documentation and generated keys, see docs/evaluation.md.
_MIN_ENTROPY = 0.85  # Of the most that a text this long could have, see _FULL_SIZE.
_FULL_SIZE = 40  # Longer random text repeats characters, so more is not expected of it.
_MIN_CHANGES = 0.4  # How often the kind of character changes. Words change rarely.


def has_random_text(value: Any) -> bool:
    """Look at every string in a JSON value, including the keys."""
    if isinstance(value, str):
        folded, _ = fold(value)
        return any(_looks_random(match[0]) for match in _TOKEN.finditer(folded))
    if isinstance(value, dict):
        return any(has_random_text(item) for pair in value.items() for item in pair)
    if isinstance(value, list):
        return any(has_random_text(item) for item in value)
    return False


def _looks_random(token: str) -> bool:
    kinds = [_kind(char) for char in token]
    if not {"lower", "upper", "digit"} <= set(kinds):
        return False
    size = len(token)
    if sum(a != b for a, b in pairwise(kinds)) / (size - 1) < _MIN_CHANGES:
        return False
    entropy = -sum(n / size * math.log2(n / size) for n in Counter(token).values())
    return entropy / math.log2(min(size, _FULL_SIZE)) >= _MIN_ENTROPY


def _kind(char: str) -> str:
    if char.isdigit():
        return "digit"
    if char.isalpha():
        return "upper" if char.isupper() else "lower"
    return "symbol"
