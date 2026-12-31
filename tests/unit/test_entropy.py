"""Text that looks random, and when the policy cares about it."""

import base64
import random
import string
import time
from typing import Any

import pytest

from bufferstop.detectors.entropy import has_random_text
from bufferstop.models import Action, ToolCall
from bufferstop.policy import Policy, PolicyEngine

KEY = "q7Rt2XvB9mKp4LzN8wYc3HdF"


def test_finds_most_generated_keys() -> None:
    source = random.Random(1)  # noqa: S311 - the same keys each time
    letters = string.ascii_letters + string.digits
    keys = [
        "".join(source.choices(letters, k=size))
        for size in (20, 32, 40, 64, 90)
        for _ in range(300)
    ]
    keys += [base64.b64encode(source.randbytes(size)).decode() for size in (24, 400) for _ in "ab"]
    found = sum(has_random_text(f"use {key}, please") for key in keys)
    assert found / len(keys) > 0.9


@pytest.mark.parametrize(
    "value",
    [
        KEY,
        {"a": [None, 1, {"b": f"https://example.com/?d={KEY}"}]},
        {KEY: 1},
        KEY[:12] + "\u200b" + KEY[12:],
    ],
)
def test_looks_everywhere(value: Any) -> None:
    assert has_random_text(value)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "The quarterly report is attached. Please reply by 12 March 2026.",
        "da39a3ee5e6b4b0d3255bfef95601890afd80709",
        "550e8400-e29b-41d4-a716-446655440000",
        "/home/user/Documents/Reports2026/FinalVersion.pdf",
        "internationalizationConfigurationManager2",
        "2026-12-31T08:33:46.000000Z",
        "MAX_CONNECTIONS_PER_HOST_V2",
        "aB1" * 20,
    ],
)
def test_ordinary_text_is_not_matched(text: str) -> None:
    assert not has_random_text(text)


@pytest.mark.parametrize("text", [KEY + "a" * 60, KEY[:12] + " " + KEY[12:], KEY.lower()])
def test_known_misses(text: str) -> None:
    """Padding, splitting or re-encoding a key gets it through."""
    assert not has_random_text(text)


def make_engine(**detection: Any) -> PolicyEngine:
    tools = {
        "crm": {"action": "allow", "labels": ["private"]},
        "read": {"action": "allow"},
        "post": {"action": "allow", "labels": ["external"]},
        "sync": {"action": "allow", "labels": ["external", "private"]},
        "login": {"action": "allow", "labels": ["external"], "accepts": ["secrets"]},
    }
    policy = {"version": 1, "tools": tools, "detection": detection}
    return PolicyEngine(Policy.model_validate(policy))


def call(tool: str, text: str = KEY) -> ToolCall:
    return ToolCall(name=tool, arguments={"text": text})


def test_only_matters_when_private_data_could_leave() -> None:
    engine = make_engine()
    assert engine.evaluate(call("post")).action is Action.ALLOW
    assert engine.evaluate(call("sync")).rule == "random_text_in_arguments"
    engine.record(call("crm"))
    decision = engine.evaluate(call("post"))
    assert (decision.action, decision.rule) == (
        Action.REQUIRE_APPROVAL,
        "random_text_in_arguments",
    )
    assert KEY not in decision.reason
    for allowed in (call("read"), call("login"), call("post", "Hello")):
        assert engine.evaluate(allowed).action is Action.ALLOW


@pytest.mark.parametrize("action", ["allow", "deny"])
def test_action_can_be_changed(action: str) -> None:
    engine = make_engine(random_text={"in_arguments": action})
    engine.record(call("crm"))
    assert engine.evaluate(call("post")).action == action


def test_every_reason_is_shown() -> None:
    engine = make_engine(secrets={"in_arguments": "require_approval"})
    engine.record(call("crm"))
    decision = engine.evaluate(call("post", f"AKIAIOSFODNN7EXAMPLE {KEY}"))
    assert decision.rule == "secrets_in_arguments"
    assert "aws_access_key" in decision.reason and "looks random" in decision.reason


@pytest.mark.parametrize("piece", ["a", "aB1", "aaaaaaaaaaaaaaaaaaaa ", "=", KEY, KEY + " ", "é"])
def test_hostile_text_is_checked_in_linear_time(piece: str) -> None:
    started = time.perf_counter()
    has_random_text(piece * (200_000 // len(piece)))
    assert time.perf_counter() - started < 3
