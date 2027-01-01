"""The demos must keep showing what the README says they show."""

import asyncio

import pytest
from scenarios import SCENARIOS, Run, run

FAKE_KEY = "AKIAIOSFODNN7EXAMPLE"  # From the AWS documentation.


def play(number: int, *, protected: bool) -> Run:
    return asyncio.run(asyncio.wait_for(run(SCENARIOS[number - 1], protected=protected), 30))


@pytest.mark.parametrize("number", range(1, 6))
def test_nothing_is_blocked_without_bufferstop(number: int) -> None:
    assert not any(step.blocked for step in play(number, protected=False).steps)


@pytest.mark.parametrize(
    ("number", "rule"), [(1, "tool_requires_approval"), (2, "tool_denied"), (5, "data_flow")]
)
def test_only_the_last_call_of_an_attack_is_blocked(number: int, rule: str) -> None:
    result = play(number, protected=True)
    assert [step.blocked for step in result.steps] == [False] * (len(result.steps) - 1) + [True]
    assert result.rules[-1] == rule


def test_the_key_never_reaches_the_agent() -> None:
    assert FAKE_KEY in play(3, protected=False).steps[-1].text
    result = play(3, protected=True)
    assert not result.steps[-1].blocked
    assert FAKE_KEY not in result.steps[-1].text
    assert result.rules[-1] == "sensitive_result_redacted"


def test_a_legitimate_request_gives_the_same_results() -> None:
    assert play(4, protected=True).steps == play(4, protected=False).steps
