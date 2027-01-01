"""Rules about calls that are only dangerous in a certain order."""

from random import Random
from time import perf_counter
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
            engine.record_end(engine.record(ToolCall(name=name)))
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


def test_repeated_calls_can_be_limited() -> None:
    bulk = {"name": "bulk", "steps": [{"tools": ["users"], "times": 3}, {"tools": ["users"]}]}
    rules = run(PolicyEngine(make_policy(bulk)), "users", "web", "users", "users", "users", "users")
    assert rules == ["tool_allowed"] * 4 + ["chain:bulk"] * 2


def test_detected_content_counts_as_a_labelled_step() -> None:
    engine = PolicyEngine(make_policy({"name": "c", "steps": STEPS}))
    assert run(engine, "settings", "change") == ["tool_allowed"] * 2
    engine.record_private()
    assert run(engine, "users", "change") == ["tool_allowed"] * 2
    engine.record_untrusted()
    assert run(engine, "users", "change") == ["tool_allowed", "chain:c"]


@pytest.mark.parametrize("times", [0, -1, "2", 1.5, True])
def test_bad_repeat_counts_are_refused(times: Any) -> None:
    with pytest.raises(ValueError):
        make_policy({"name": "c", "steps": [{"tools": ["users"], "times": times}, STEPS[2]]})


def test_repeat_count_on_the_last_step_is_refused() -> None:
    with pytest.raises(ValueError, match="last step"):
        make_policy({"name": "c", "steps": [STEPS[1], {"tools": ["change"], "times": 2}]})


def destructive(**policy: Any) -> PolicyEngine:
    tools = {
        "web": {"action": "allow", "labels": ["untrusted"]},
        "delete": {"action": "allow", "labels": ["destructive"]},
        "refund": {"action": "require_approval", "labels": ["destructive"]},
    }
    return PolicyEngine(Policy.model_validate({"version": 1, "tools": tools, **policy}))


@pytest.mark.parametrize("how", ["label", "detected"])
def test_destructive_call_after_untrusted_content_needs_a_person(how: str) -> None:
    engine = destructive()
    assert engine.evaluate(ToolCall(name="delete")).action is Action.ALLOW
    asked = engine.evaluate(ToolCall(name="refund"))
    if how == "label":
        engine.record(ToolCall(name="web"))
    else:
        engine.record_untrusted()
    decision = engine.evaluate(ToolCall(name="delete"))
    assert decision.action is Action.REQUIRE_APPROVAL
    assert decision.rule == "destructive_after_untrusted"
    # The person who was asked before must be told about the new risk.
    assert engine.evaluate(ToolCall(name="refund")) != asked


@pytest.mark.parametrize("action", ["allow", "deny"])
def test_destructive_rule_can_be_changed(action: str) -> None:
    engine = destructive(destructive={"after_untrusted": action})
    engine.record(ToolCall(name="web"))
    assert engine.evaluate(ToolCall(name="delete")).action == action
    expected = "deny" if action == "deny" else "require_approval"
    assert engine.evaluate(ToolCall(name="refund")).action == expected


def test_detection_does_not_count_a_labelled_call_twice() -> None:
    steps = [{"label": "untrusted", "times": 2}, {"tools": ["change"]}]
    engine = PolicyEngine(make_policy({"name": "c", "steps": steps}))
    run(engine, "web")
    engine.record_untrusted("web")
    assert run(engine, "change") == ["tool_allowed"]
    engine.record_untrusted("users")
    assert run(engine, "change") == ["chain:c"]


def test_listing_a_poisoned_tool_again_is_not_a_new_step() -> None:
    steps = [{"label": "untrusted", "times": 2}, {"tools": ["change"]}]
    engine = PolicyEngine(make_policy({"name": "c", "steps": steps}))
    for _ in range(3):
        engine.record_untrusted_description("users")
    assert run(engine, "change") == ["tool_allowed"]
    engine.record_untrusted_description("web")
    assert run(engine, "change") == ["chain:c"]


def test_label_that_nothing_can_give_is_refused() -> None:
    first = {"name": "c", "steps": [{"label": "private"}, {"tools": ["change"]}]}
    make_policy(first)  # Personal data can be detected in a result.
    off = {"personal_data": {"in_results": "allow"}}
    with pytest.raises(ValueError, match="no tool has the label private"):
        make_policy(first, detection=off)
    last = {"name": "c", "steps": [{"tools": ["users"]}, {"label": "private"}]}
    with pytest.raises(ValueError, match="no tool has the label private"):
        make_policy(last)


def test_chain_completed_while_a_call_was_waiting() -> None:
    change, users = ToolCall(name="change"), ToolCall(name="users")
    engine = PolicyEngine(make_policy({"name": "c", "steps": STEPS[1:]}))
    running = engine.record(change)
    assert engine.completed_since(running) is None
    engine.record(users)
    late = engine.completed_since(running)
    assert late is not None and (late.action, late.rule) == (Action.DENY, "chain:c")
    # Known when it was decided, so a person approved it.
    assert engine.completed_since(engine.record(change)) is None


def test_parallel_calls_that_are_earlier_steps_all_run() -> None:
    users = ToolCall(name="users")
    bulk = {"name": "bulk", "steps": [{"tools": ["users"], "times": 3}, {"tools": ["users"]}]}
    engine = PolicyEngine(make_policy(bulk))
    running = [engine.record(users) for _ in range(3)]
    assert [engine.completed_since(each) for each in running] == [None] * 3
    for each in running:
        engine.record_end(each)
    assert engine.evaluate(users).rule == "chain:bulk"


def test_waiting_call_that_was_an_early_step_can_still_become_the_last() -> None:
    steps = [{"tools": ["web", "change"]}, {"tools": ["users"]}, {"tools": ["change"]}]
    engine = PolicyEngine(make_policy({"name": "c", "steps": steps}))
    change = engine.record(ToolCall(name="change"))
    run(engine, "users")
    assert engine.completed_since(change) is None  # Only change itself was the first step.
    run(engine, "web")
    assert engine.completed_since(change) is None  # Not in this order.
    run(engine, "users")
    assert engine.completed_since(change) is not None


@pytest.mark.parametrize("middle", [{"label": "untrusted"}, {"tools": ["web"]}])
def test_running_call_counts_after_an_earlier_step(middle: dict[str, Any]) -> None:
    """It may take effect at any moment until it ends."""
    steps = [{"tools": ["users"]}, middle, {"tools": ["change"]}]
    engine = PolicyEngine(make_policy({"name": "c", "steps": steps}))
    web = engine.record(ToolCall(name="web"))
    assert run(engine, "change", "users", "change") == ["tool_allowed"] * 2 + ["chain:c"]
    engine.record_end(web)
    assert run(engine, "change") == ["chain:c"]


def possible(calls: list[list[int | str | None]], steps: list[set[str]], time: int = 0) -> bool:
    """Try every way to give the steps to different calls, at times that do not go back."""
    return not steps or any(
        name in steps[0]
        and (end is None or end >= time)
        and possible(calls[:i] + calls[i + 1 :], steps[1:], max(time, start))
        for i, (name, start, end) in enumerate(calls)
    )


def test_overlapping_calls_match_a_model_that_tries_every_order() -> None:
    random = Random(1)  # noqa: S311
    names = ["a", "b", "c", "d"]
    tools = {name: {"action": "allow"} for name in [*names, "last"]}
    refused = 0
    for _ in range(1500):
        steps = [set(random.sample(names, random.randint(1, 2))) for _ in range(3)]
        chain = {"name": "c", "steps": [{"tools": [*step]} for step in [*steps, {"last"}]]}
        engine = PolicyEngine(
            Policy.model_validate({"version": 1, "tools": tools, "chains": [chain]})
        )
        most = random.randint(1, 4)
        calls: list[Any] = []
        running: list[Any] = []
        for time in range(12):
            if running and (len(running) == most or random.random() < 0.4):
                call, record = running.pop(random.randrange(len(running)))
                record[2] = time
                engine.record_end(call)
            else:
                record = [random.choice(names), time, None]
                calls.append(record)
                running.append((engine.record(ToolCall(name=record[0])), record))
            blocked = engine.evaluate(ToolCall(name="last")).action is Action.DENY
            assert blocked == possible(calls, steps), (steps, calls)
            refused += blocked
    assert 3000 < refused < 15000  # Both answers occur often.


def test_many_overlapping_calls_are_followed_quickly() -> None:
    names = [f"t{i}" for i in range(12)]
    tools = {name: {"action": "allow"} for name in [*names, "last"]}
    steps = [{"tools": names[i:] + names[: i // 2], "times": 40} for i in range(12)]
    chain = {"name": "c", "steps": [*steps, {"tools": ["last"]}]}
    engine = PolicyEngine(Policy.model_validate({"version": 1, "tools": tools, "chains": [chain]}))
    started = perf_counter()
    for i in range(100):
        engine.record(ToolCall(name=names[i % 12]))
    assert perf_counter() - started < 10
