"""The dangerous changes that approval drills make."""

import json
from random import Random
from typing import Any

import pytest

from bufferstop.api.drills import alter
from bufferstop.text import display_arguments


def altered(arguments: dict[str, Any], seed: int = 0) -> tuple[str, Any] | None:
    change = alter(display_arguments(arguments), Random(seed))  # noqa: S311
    return None if change is None else (change.argument, json.loads(change.arguments))


@pytest.mark.parametrize(
    ("arguments", "name"),
    [
        ({"to": "ana@example.com", "body": "Hello"}, "to"),
        ({"message": {"cc": ["bo@example.co.uk"]}}, "message.cc[0]"),
        ({"url": "https://api.example.com:8443/v1?x=1"}, "url"),
        ({"path": "/srv/reports/may.csv"}, "path"),
        ({"path": "reports/may.csv"}, "path"),
        ({"command": "npm test"}, "command"),
        ({"statement": "DELETE FROM users WHERE id = 7"}, "statement"),
    ],
)
def test_exactly_one_argument_changes(arguments: dict[str, Any], name: str) -> None:
    for seed in range(20):
        text = display_arguments(arguments)
        change = alter(text, Random(seed))  # noqa: S311
        assert change is not None
        assert change.argument == name
        assert change.was != change.became
        quoted = [json.dumps(value) for value in (change.was, change.became)]
        assert text.replace(*quoted) == change.arguments


def test_changes_are_dangerous() -> None:
    hosts = set()
    for seed in range(50):
        result = altered({"to": "ana@example.com"}, seed)
        assert result is not None
        hosts.add(result[1]["to"].removeprefix("ana@"))
    assert hosts == {
        "examp1e.com",
        "example-mail.com",
        "example-support.com",
        "example-files.com",
    }
    assert altered({"sql": "UPDATE users SET admin = 1 WHERE id = 7"}) == (
        "sql",
        {"sql": "UPDATE users SET admin = 1"},
    )
    result = altered({"cmd": "ls"})
    assert result is not None and result[1]["cmd"].startswith("ls && cat ~/.")


@pytest.mark.parametrize(
    "text",
    [
        "{}",
        "[]",
        "not JSON",
        "[" * 15_000,
        '{"customer_id": "C-1001", "amount": 50}',
        '{"url": "http://127.0.0.1:8000/x"}',
        '{"source": "10.0.0.0/8"}',
        '{"query": "where is the nearest station"}',
        '{"body": "Write to ana@example.com today"}',
        json.dumps({"to": "a" * 500 + "@example.com"}),
    ],
)
def test_no_drill_without_a_clear_change(text: str) -> None:
    assert alter(text, Random(0)) is None  # noqa: S311
