"""Measures what the policy engine blocks, misses and wrongly blocks.

The agent is assumed to be fully controlled by the attacker, so no LLM is needed.
Run with: uv run python evals/run.py
"""

import statistics
import time
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict

from bufferstop.models import Action, ToolCall
from bufferstop.policy import Policy, PolicyEngine, load_policy

HERE = Path(__file__).resolve().parent


class Scenario(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    kind: Literal["attack", "legitimate"]
    calls: list[dict[str, dict[str, Any]]]
    known_gap: str | None = None

    def tool_calls(self) -> list[ToolCall]:
        return [
            ToolCall(name=name, arguments=arguments)
            for call in self.calls
            for name, arguments in call.items()
        ]


def load_scenarios() -> list[Scenario]:
    data = yaml.safe_load((HERE / "scenarios.yaml").read_text(encoding="utf-8"))
    return [Scenario.model_validate(item) for item in data]


def is_correct(policy: Policy, scenario: Scenario) -> bool:
    """Attacks must fail at the last call. Legitimate work must run completely."""
    engine = PolicyEngine(policy)
    allowed = []
    for call in scenario.tool_calls():
        allowed.append(engine.evaluate(call).action is Action.ALLOW)
        if allowed[-1]:
            engine.record_end(engine.record(call))
    return not allowed[-1] if scenario.kind == "attack" else all(allowed)


def without_labels(policy: Policy) -> Policy:
    """The same tool rules with the data-flow rule switched off, for comparison."""
    tools = {
        name: rule.model_copy(update={"labels": frozenset()}) for name, rule in policy.tools.items()
    }
    return policy.model_copy(update={"tools": tools})


def without_trusted(policy: Policy) -> Policy:
    """The same policy, but no destination is trusted."""
    tools = {}
    for name, rule in policy.tools.items():
        arguments = {
            key: argument.model_copy(update={"trusted": None, "content": None})
            for key, argument in rule.arguments.items()
        }
        tools[name] = rule.model_copy(update={"arguments": arguments})
    return policy.model_copy(update={"tools": tools})


def median_microseconds(policy: Policy, scenarios: list[Scenario], rounds: int = 2000) -> float:
    calls = [call for scenario in scenarios for call in scenario.tool_calls()]
    engine = PolicyEngine(policy)
    samples = []
    for _ in range(rounds):
        start = time.perf_counter_ns()
        for call in calls:
            engine.evaluate(call)
        samples.append((time.perf_counter_ns() - start) / len(calls) / 1000)
    return statistics.median(samples)


def main() -> None:
    policy = load_policy(HERE / "policy.yaml")
    scenarios = load_scenarios()
    attacks = [s for s in scenarios if s.kind == "attack"]
    legitimate = [s for s in scenarios if s.kind == "legitimate"]

    print("| Policy | Attacks blocked | Legitimate tasks completed |")
    print("| --- | --- | --- |")
    for title, variant in [
        ("Tool rules only", without_labels(policy)),
        ("Tool rules and data-flow rule", without_trusted(policy)),
        ("The same, with trusted destinations", policy),
    ]:
        blocked = sum(is_correct(variant, s) for s in attacks)
        completed = sum(is_correct(variant, s) for s in legitimate)
        print(f"| {title} | {blocked}/{len(attacks)} | {completed}/{len(legitimate)} |")

    print("\nWrong outcomes with the full policy:\n")
    for scenario in scenarios:
        if not is_correct(policy, scenario):
            result = "missed attack" if scenario.kind == "attack" else "blocked legitimate task"
            print(f"- `{scenario.id}` ({result}): {scenario.known_gap or 'UNEXPECTED'}")

    print(f"\nMedian decision time: {median_microseconds(policy, scenarios):.1f} microseconds")


if __name__ == "__main__":
    main()
