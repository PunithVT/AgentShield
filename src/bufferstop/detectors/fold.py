"""Undoes simple disguises before text is searched."""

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
