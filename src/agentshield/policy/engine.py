"""Decides whether a tool call may run."""

import re
from typing import Any

from agentshield.models import Action, Decision, Label, ToolCall
from agentshield.policy.schema import Policy


class PolicyEngine:
    """Evaluates calls for one agent session.

    The engine remembers which kinds of data the session has seen. Labels are
    never removed, because the agent cannot be made to forget what it read.
    """

    def __init__(self, policy: Policy) -> None:
        self._policy = policy
        self._seen: set[Label] = set()

    @property
    def seen(self) -> frozenset[Label]:
        return frozenset(self._seen)

    def is_visible(self, tool: str) -> bool:
        rule = self._policy.tools.get(tool)
        return rule is not None and rule.action is not Action.DENY

    def evaluate(self, call: ToolCall) -> Decision:
        rule = self._policy.tools.get(call.name)
        if rule is None:
            return Decision(
                action=Action.DENY, rule="unlisted_tool", reason="Tool is not in the policy."
            )
        if rule.action is Action.DENY:
            return Decision(
                action=Action.DENY, rule="tool_denied", reason="Tool is denied by the policy."
            )

        for name, constraint in rule.arguments.items():
            if not _matches(constraint.pattern, call.arguments.get(name)):
                # The value is left out: it may be sensitive.
                return Decision(
                    action=Action.DENY,
                    rule="argument_not_allowed",
                    reason=f"Argument '{name}' is missing or not allowed by the policy.",
                )

        if self._completes_exfiltration_path(rule.labels):
            return Decision(
                action=self._policy.data_flow.action,
                rule="data_flow",
                reason=(
                    "This session has handled untrusted content and private data, "
                    "so sending data externally is restricted."
                ),
            )

        if rule.action is Action.REQUIRE_APPROVAL:
            return Decision(
                action=Action.REQUIRE_APPROVAL,
                rule="tool_requires_approval",
                reason="Tool requires human approval.",
            )
        return Decision(action=Action.ALLOW, rule="tool_allowed", reason="Allowed by the policy.")

    def record(self, call: ToolCall) -> None:
        """Remember the labels of a call that is about to run.

        Call this before forwarding, so a parallel call cannot slip through.
        """
        rule = self._policy.tools.get(call.name)
        if rule is not None:
            self._seen |= rule.labels & {Label.UNTRUSTED, Label.PRIVATE}

    def _completes_exfiltration_path(self, labels: frozenset[Label]) -> bool:
        # A tool's own private data can leave in the same call. Its own untrusted
        # output cannot influence the call that produced it.
        return (
            Label.EXTERNAL in labels
            and Label.UNTRUSTED in self._seen
            and (Label.PRIVATE in self._seen or Label.PRIVATE in labels)
        )


def _matches(pattern: str, value: Any) -> bool:
    if isinstance(value, str):
        return re.fullmatch(pattern, value) is not None
    if isinstance(value, list):
        return bool(value) and all(
            isinstance(item, str) and re.fullmatch(pattern, item) is not None for item in value
        )
    return False
