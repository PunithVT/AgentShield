import json

import pytest

from agentshield.text import clean, clean_names, display_arguments


def test_arguments_stay_readable() -> None:
    arguments = {"to": "日本語", "note": "नमस्ते é 🙂", "list": [1, None, "a\nb"]}
    shown = display_arguments(arguments)
    assert "日本語" in shown and "नमस्ते é 🙂" in shown and "\n  " in shown
    assert '"a\\nb"' in shown
    assert json.loads(shown) == arguments


@pytest.mark.parametrize(
    "char",
    ["\x00", "\x1b", "\x7f", "\x85", "\u202e", "\u2066", "\u200b", "\u200d", "\ufeff", "\u2028",
     "\u2029", "\ud800", "\ue000", "\ufe0f", "\u3164", "\U000e0041", "\U000f0000"],
)  # fmt: skip
def test_hidden_characters_are_escaped(char: str) -> None:
    arguments = {f"k{char}": f"safe{char}evil"}
    shown = display_arguments(arguments)
    assert char not in shown
    assert "\\u" in shown
    assert json.loads(shown) == arguments
    assert char not in clean(f"tool{char}")


def test_a_literal_escape_looks_different_from_a_hidden_character() -> None:
    assert display_arguments({"a": "\\u202e"}) != display_arguments({"a": "\u202e"})


def test_names_are_capped() -> None:
    assert clean("send_email") == "send_email"
    assert clean("x" * 200) == "x" * 200
    assert clean("x" * 1_000_000) == "x" * 199 + "…"
    assert len(clean("\U000e0041" * 200)) == 200
    names = clean_names(f"{number:05}" for number in range(10_000))
    assert names[0] == "00000"
    assert (len(names), names[-1]) == (101, "… 9900 more")
