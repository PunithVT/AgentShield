from typing import Any

import pytest

from bufferstop.models import Action, ToolCall
from bufferstop.policy import Policy, PolicyEngine


def make_engine(flow: str = "deny") -> PolicyEngine:
    return PolicyEngine(
        Policy.model_validate(
            {
                "version": 1,
                "data_flow": {"action": flow},
                "tools": {
                    "web": {"action": "allow", "labels": ["untrusted"]},
                    "crm": {"action": "allow", "labels": ["private"]},
                    "email": {"action": "allow", "labels": ["external"]},
                    "forward": {"action": "allow", "labels": ["private", "external"]},
                    "fetch": {"action": "allow", "labels": ["untrusted", "external"]},
                    "refund": {"action": "require_approval"},
                    "delete": {"action": "deny"},
                    "lookup": {"action": "allow", "arguments": {"id": {"pattern": "C-[0-9]+"}}},
                    "note": {
                        "action": "allow",
                        "arguments": {"to": {"pattern": "team"}, "text": {"any": True}},
                    },
                },
            }
        )
    )


def run(engine: PolicyEngine, name: str) -> Action:
    call = ToolCall(name=name)
    decision = engine.evaluate(call)
    if decision.action is Action.ALLOW:
        engine.record(call)
    return decision.action


@pytest.mark.parametrize(
    ("tool", "action", "rule"),
    [
        ("web", Action.ALLOW, "tool_allowed"),
        ("delete", Action.DENY, "tool_denied"),
        ("unknown", Action.DENY, "unlisted_tool"),
        ("WEB", Action.DENY, "unlisted_tool"),
        ("refund", Action.REQUIRE_APPROVAL, "tool_requires_approval"),
    ],
)
def test_tool_rules(tool: str, action: Action, rule: str) -> None:
    decision = make_engine().evaluate(ToolCall(name=tool))
    assert (decision.action, decision.rule) == (action, rule)


@pytest.mark.parametrize("value", ["C-1", ["C-1", "C-2"]])
def test_matching_argument_is_allowed(value: Any) -> None:
    call = ToolCall(name="lookup", arguments={"id": value})
    assert make_engine().evaluate(call).action is Action.ALLOW


@pytest.mark.parametrize(
    "arguments",
    [{}, {"id": "C-1; DROP"}, {"id": "xC-1"}, {"id": "C-1\n"}, {"id": 1}, {"id": None},
     {"id": []}, {"id": ["C-1", "bad"]}, {"id": {"x": "C-1"}}],
)  # fmt: skip
def test_other_arguments_are_denied(arguments: dict[str, Any]) -> None:
    decision = make_engine().evaluate(ToolCall(name="lookup", arguments=arguments))
    assert decision.rule == "argument_not_allowed"


@pytest.mark.parametrize("extra", [{}, {"text": "a\nb"}, {"text": 1}, {"text": None}])
def test_argument_with_any_value_is_allowed(extra: dict[str, Any]) -> None:
    call = ToolCall(name="note", arguments={"to": "team"} | extra)
    assert make_engine().evaluate(call).action is Action.ALLOW


@pytest.mark.parametrize("name", ["cc", "TO", "to ", "hunter2"])
def test_argument_that_the_policy_does_not_name_is_denied(name: str) -> None:
    call = ToolCall(name="note", arguments={"to": "team", name: "team"})
    decision = make_engine().evaluate(call)
    assert (decision.action, decision.rule) == (Action.DENY, "argument_not_allowed")
    assert "hunter2" not in decision.reason


def test_tool_without_argument_rules_takes_any_argument() -> None:
    call = ToolCall(name="web", arguments={"url": "https://example.com"})
    assert make_engine().evaluate(call).action is Action.ALLOW


def test_reason_does_not_leak_the_argument_value() -> None:
    call = ToolCall(name="lookup", arguments={"id": "hunter2"})
    assert "hunter2" not in make_engine().evaluate(call).reason


@pytest.mark.parametrize("reads", [("web", "crm"), ("crm", "web"), ("web", "crm", "web")])
def test_external_call_is_denied_after_untrusted_and_private(reads: tuple[str, ...]) -> None:
    engine = make_engine()
    assert all(run(engine, tool) is Action.ALLOW for tool in reads)
    assert engine.evaluate(ToolCall(name="email")).rule == "data_flow"


@pytest.mark.parametrize("reads", [(), ("web",), ("crm",)])
def test_external_call_is_allowed_with_an_incomplete_path(reads: tuple[str, ...]) -> None:
    engine = make_engine()
    for tool in reads:
        run(engine, tool)
    assert run(engine, "email") is Action.ALLOW


def test_tool_that_reads_private_and_sends_is_denied_after_untrusted() -> None:
    engine = make_engine()
    assert run(engine, "forward") is Action.ALLOW
    engine = make_engine()
    run(engine, "web")
    assert run(engine, "forward") is Action.DENY


def test_fetch_is_denied_only_once_untrusted_content_was_seen() -> None:
    engine = make_engine()
    run(engine, "crm")
    assert run(engine, "fetch") is Action.ALLOW
    assert run(engine, "fetch") is Action.DENY


def test_data_flow_can_require_approval() -> None:
    engine = make_engine("require_approval")
    run(engine, "web")
    run(engine, "crm")
    assert run(engine, "email") is Action.REQUIRE_APPROVAL


def test_sessions_are_separate() -> None:
    first = make_engine()
    run(first, "web")
    run(first, "crm")
    assert run(make_engine(), "email") is Action.ALLOW
