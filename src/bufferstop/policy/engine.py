"""Decides whether a tool call may run."""

import re
from typing import Any

from bufferstop.detectors import Category, find_in_value
from bufferstop.detectors.entropy import has_random_text
from bufferstop.detectors.scan import SECRET_KINDS
from bufferstop.models import Action, Decision, Label, ToolCall
from bufferstop.policy.schema import InjectionRule, Policy, ResultAction, ToolRule


class PolicyEngine:
    """Evaluates calls for one agent session.

    The engine remembers which kinds of data the session has seen. Labels are
    never removed, because the agent cannot be made to forget what it read.
    """

    def __init__(self, policy: Policy) -> None:
        self._policy = policy
        self._seen: set[Label] = set()
        self._blocked: dict[str, Decision] = {}
        self._chain_steps_done = [0] * len(policy.chains)

    @property
    def seen(self) -> frozenset[Label]:
        return frozenset(self._seen)

    def is_visible(self, tool: str) -> bool:
        rule = self._policy.tools.get(tool)
        return rule is not None and rule.action is not Action.DENY and tool not in self._blocked

    def block(self, tool: str, reason: str) -> Decision:
        """Deny a tool for the rest of the session, because its definition cannot be trusted."""
        decision = Decision(action=Action.DENY, rule="tool_changed", reason=reason)
        self._blocked[tool] = decision
        return decision

    def blocked(self, tool: str) -> Decision | None:
        return self._blocked.get(tool)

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

        if call.name in self._blocked:
            return self._blocked[call.name]

        for name, constraint in rule.arguments.items():
            if not _matches(constraint.pattern, call.arguments.get(name)):
                # The value is left out: it may be sensitive.
                return Decision(
                    action=Action.DENY,
                    rule="argument_not_allowed",
                    reason=f"Argument '{name}' is missing or not allowed by the policy.",
                )

        findings = [
            finding
            for finding in (
                self._check_sensitive_arguments(rule, call),
                self._check_random_text(rule, call),
                *self._check_chains(rule, call),
            )
            if finding is not None
        ]
        for finding in findings:
            if finding.action is Action.DENY:
                return finding

        if self._completes_exfiltration_path(rule.labels):
            reason = (
                "This session has handled untrusted content and private data, "
                "so sending data externally is restricted."
            )
            return Decision(
                action=self._policy.data_flow.action,
                rule="data_flow",
                reason=" ".join([reason, *(finding.reason for finding in findings)]),
            )

        if findings:
            # The person who decides must see every reason.
            reason = " ".join(finding.reason for finding in findings)
            return findings[0].model_copy(update={"reason": reason})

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
            for index, chain in enumerate(self._policy.chains):
                done = self._chain_steps_done[index]
                # The last step is never marked as done, so the chain keeps applying.
                if done < len(chain.steps) - 1 and chain.steps[done].matches(
                    call.name, rule.labels
                ):
                    self._chain_steps_done[index] += 1

    def record_private(self) -> None:
        """Remember that a result held private data, whatever its tool's labels say."""
        self._seen.add(Label.PRIVATE)

    def record_untrusted(self) -> None:
        """Remember that the agent saw text that looks like an attack."""
        self._seen.add(Label.UNTRUSTED)

    @property
    def injection(self) -> InjectionRule:
        return self._policy.detection.injection

    def result_checks(self) -> dict[ResultAction, frozenset[str]]:
        """Which kinds of sensitive data to look for in results, by what to do with them."""
        detection = self._policy.detection
        checks: dict[ResultAction, frozenset[str]] = {}
        for action, kinds in (
            (detection.secrets.in_results, SECRET_KINDS),
            (detection.personal_data.in_results, detection.personal_data.kinds),
        ):
            checks[action] = checks.get(action, frozenset()) | kinds
        checks.pop(ResultAction.ALLOW, None)
        return checks

    def _check_sensitive_arguments(self, rule: ToolRule, call: ToolCall) -> Decision | None:
        """Return the strictest decision, or None if nothing sensitive was found."""
        detection = self._policy.detection
        found: dict[Action, dict[Category, frozenset[str]]] = {}
        for category, action, kinds in (
            (Category.SECRETS, detection.secrets.in_arguments, SECRET_KINDS),
            (
                Category.PERSONAL_DATA,
                detection.personal_data.in_arguments,
                detection.personal_data.kinds,
            ),
        ):
            if action is Action.ALLOW or category in rule.accepts:
                continue
            if names := find_in_value(call.arguments, kinds):
                found.setdefault(action, {})[category] = names
        for action in (Action.DENY, Action.REQUIRE_APPROVAL):
            if categories := found.get(action):
                listed = ", ".join(sorted(frozenset().union(*categories.values())))
                return Decision(
                    action=action,
                    rule=f"{next(iter(categories))}_in_arguments",
                    reason=f"The arguments seem to contain sensitive data: {listed}.",
                )
        return None

    def _check_random_text(self, rule: ToolRule, call: ToolCall) -> Decision | None:
        action = self._policy.detection.random_text.in_arguments
        if (
            action is Action.ALLOW
            or Label.EXTERNAL not in rule.labels
            or not self._has_private_data(rule.labels)
            or Category.SECRETS in rule.accepts
            or not has_random_text(call.arguments)
        ):
            return None
        return Decision(
            action=action,
            rule="random_text_in_arguments",
            reason=(
                "This session has handled private data, and the arguments contain text that "
                "looks random, like a key or encoded data."
            ),
        )

    def _check_chains(self, rule: ToolRule, call: ToolCall) -> list[Decision]:
        return [
            Decision(
                action=chain.action,
                rule=f"chain:{chain.name}",
                reason=f"This call would complete the restricted chain '{chain.name}'.",
            )
            for chain, done in zip(self._policy.chains, self._chain_steps_done, strict=True)
            if done == len(chain.steps) - 1 and chain.steps[-1].matches(call.name, rule.labels)
        ]

    def _has_private_data(self, labels: frozenset[Label]) -> bool:
        # A tool's own private data can leave in the same call.
        return Label.PRIVATE in self._seen or Label.PRIVATE in labels

    def _completes_exfiltration_path(self, labels: frozenset[Label]) -> bool:
        # A tool's own untrusted output cannot influence the call that produced it.
        return (
            Label.EXTERNAL in labels
            and Label.UNTRUSTED in self._seen
            and self._has_private_data(labels)
        )


def _matches(pattern: str, value: Any) -> bool:
    if isinstance(value, str):
        return re.fullmatch(pattern, value) is not None
    if isinstance(value, list):
        return bool(value) and all(
            isinstance(item, str) and re.fullmatch(pattern, item) is not None for item in value
        )
    return False
