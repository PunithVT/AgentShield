"""Rules about calls that are only dangerous in a certain order."""

from typing import Any

import pytest

from bufferstop.models import Action, ToolCall
from bufferstop.policy import Policy, PolicyEngine

TOOLS: dict[str, Any] = {
    "web": {"action": "allow", "labels": ["untrusted"]},
    "users": {"action": "allow"},
    "settings": {"action": "allow"},
    "change": {"action": "allow"},
    "post": {"action": "allow", "labels": ["external"]},
    "refund": {"action": "require_approval"},
}
STEPS = [{"label": "untrusted"}, {"tools": ["users", "settings"]}, {"tools": ["change"]}]


def make_policy(*chains: dict[str, Any], **other: Any) -> Policy:
    return Policy.model_validate({"version": 1, "tools": TOOLS, "chains": chains, **other})


def run(engine: PolicyEngine, *names: str) -> list[str]:
    rules = []
    for name in names:
        decision = engine.evaluate(ToolCall(name=name))
        rules.append(decision.rule)
        if decision.action is Action.ALLOW:
            engine.record(ToolCall(name=name))
    return rules


@pytest.mark.parametrize(
    ("calls", "blocked"),
    [
        (["web", "users", "change"], True),
        (["web", "post", "settings", "web", "post", "change"], True),
        (["users", "web", "change"], False),
        (["web", "change"], False),
        (["users", "change"], False),
        (["web", "users", "post"], False),
    ],
)
def test_order_decides(calls: list[str], blocked: bool) -> None:
    rules = run(PolicyEngine(make_policy({"name": "c", "steps": STEPS})), *calls)
    assert (rules[-1] == "chain:c") is blocked
    assert set(rules[:-1]) == {"tool_allowed"}


def test_chain_keeps_applying_and_can_ask_a_person() -> None:
    chain = {"name": "c", "steps": STEPS, "action": "require_approval"}
    engine = PolicyEngine(make_policy(chain))
    assert run(engine, "web", "users", "change", "change")[2:] == ["chain:c"] * 2
    assert engine.evaluate(ToolCall(name="change")).action is Action.REQUIRE_APPROVAL
    engine.record(ToolCall(name="change"))  # Approved once.
    assert run(engine, "change") == ["chain:c"]


def test_one_call_is_one_step() -> None:
    twice = {"name": "twice", "steps": [{"tools": ["users"]}, {"tools": ["users"]}]}
    assert run(PolicyEngine(make_policy(twice)), "users", "users") == [
        "tool_allowed",
        "chain:twice",
    ]


def test_denied_calls_do_not_count_and_the_strictest_rule_wins() -> None:
    ask = {"name": "ask", "steps": STEPS[1:], "action": "require_approval"}
    deny = {"name": "deny", "steps": STEPS[1:]}
    engine = PolicyEngine(make_policy(ask, deny))
    assert run(engine, "refund", "users", "change")[-1] == "chain:deny"
    first = {"name": "first", "steps": [{"tools": ["refund"]}, {"tools": ["change"]}]}
    assert run(PolicyEngine(make_policy(first)), "refund", "change")[-1] == "tool_allowed"


@pytest.mark.parametrize(
    "chains",
    [
        [{"name": "c", "steps": [{"tools": ["users"]}]}],
        [{"name": "c", "steps": [{"tools": ["users"]}, {"tools": ["typo"]}]}],
        [{"name": "c", "steps": [{"tools": ["users"]}, {}]}],
        [{"name": "c", "steps": [{"tools": ["users"]}, {"tools": ["change"], "label": "private"}]}],
        [{"name": "Bad name", "steps": STEPS}],
        [{"name": "c", "steps": STEPS}, {"name": "c", "steps": STEPS}],
        [{"name": "c", "steps": STEPS, "action": "allow"}],
    ],
)
def test_mistakes_are_refused(chains: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError):
        make_policy(*chains)
