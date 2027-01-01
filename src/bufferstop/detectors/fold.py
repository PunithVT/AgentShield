"""Undoes simple disguises before text is searched."""

import re
import unicodedata


def fold(text: str) -> tuple[str, list[int] | None]:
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


# YAML also breaks long lines inside quotes, with a backslash at the end of the line.
_ESCAPE = re.compile(r"""\\(?:\n[ \t]*(\\ )?|u([0-9a-fA-F]{4})|([nrt"'/\\]))""")


def unescape(text: str) -> str:
    """Undo JSON and YAML escapes, which tool results often contain as plain text."""
    return _ESCAPE.sub(_plain, text) if "\\" in text else text


def _plain(match: re.Match[str]) -> str:
    space, code, char = match.groups()
    if code:
        return chr(int(code, 16))
    if char:
        return {"n": "\n", "r": "\r", "t": "\t"}.get(char, char)
    return " " if space else ""
