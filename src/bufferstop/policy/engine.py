"""Decides whether a tool call may run."""

import re
from dataclasses import dataclass
from typing import Any
from weakref import WeakSet

from bufferstop.detectors import Category, find_in_value
from bufferstop.detectors.entropy import has_random_text
from bufferstop.detectors.links import has_link
from bufferstop.detectors.scan import SECRET_KINDS
from bufferstop.models import Action, Decision, Label, ToolCall
from bufferstop.policy.chains import ChainProgress
from bufferstop.policy.destinations import is_left_out, is_trusted
from bufferstop.policy.schema import InjectionRule, Policy, ResultAction, ResultSize, ToolRule
from bufferstop.shared import SharedMemory


class PolicyEngine:
    """Evaluates calls for one agent session.

    The engine remembers which kinds of data the session has seen. Labels are
    never removed, because the agent cannot be made to forget what it read.
    """

    def __init__(self, policy: Policy) -> None:
        self._policy = policy
        self._seen: set[Label] = set()
        self._blocked: dict[str, Decision] = {}
        self._chains = [ChainProgress(chain, policy.tools) for chain in policy.chains]
        self._waiting: WeakSet[RunningCall] = WeakSet()
        self._flagged_descriptions: set[str] = set()
        self._shared: tuple[SharedMemory, str] | None = None

    @property
    def seen(self) -> frozenset[Label]:
        return frozenset(self._seen)

    def share(self, memory: SharedMemory, session: str) -> None:
        """Learn what the agent's own tools have touched, and keep telling their hook the same.

        Call this before each call, because the hook can add labels at any time.
        """
        self._shared = memory, session
        for label in sorted(memory.seen(session) - self._seen):
            self._record_detected(label, None)
        self._tell()

    def _tell(self) -> None:
        if self._shared is not None:
            memory, session = self._shared
            memory.mark(session, self._seen)

    def is_visible(self, tool: str) -> bool:
        rule = self._policy.tools.get(tool)
        return rule is not None and rule.action is not Action.DENY and tool not in self._blocked

    def labels(self, tool: str) -> frozenset[Label]:
        rule = self._policy.tools.get(tool)
        return frozenset() if rule is None else rule.labels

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

        if rule.arguments and not call.arguments.keys() <= rule.arguments.keys():
            # Otherwise a limit on "to" could be avoided with "cc". The name is left out of
            # the reason, because the agent chooses it. The log lists all names.
            return Decision(
                action=Action.DENY,
                rule="argument_not_allowed",
                reason="The call has an argument that the policy does not name for this tool.",
            )
        for name, constraint in rule.arguments.items():
            if constraint.pattern is None:
                continue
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
                self._check_destructive(rule),
                *self._check_chains(rule, call),
            )
            if finding is not None
        ]
        for finding in findings:
            if finding.action is Action.DENY:
                return finding

        restricted = self._completes_exfiltration_path(rule.labels)
        if restricted and (problem := _destination_problem(rule, call)) is not None:
            reasons = [
                "This session has handled untrusted content and private data, "
                "so sending data externally is restricted.",
                problem,
                *(finding.reason for finding in findings),
            ]
            return Decision(
                action=self._policy.data_flow.action,
                rule="data_flow",
                reason=" ".join(reason for reason in reasons if reason),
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
        if restricted:
            return Decision(
                action=Action.ALLOW,
                rule="trusted_destination",
                reason="The data only goes to destinations that the policy trusts.",
            )
        return Decision(action=Action.ALLOW, rule="tool_allowed", reason="Allowed by the policy.")

    def record(self, call: ToolCall) -> "RunningCall":
        """Remember a call that is about to run, and its labels.

        Call this before forwarding, so a parallel call cannot slip through.
        """
        rule = self._policy.tools[call.name]
        self._seen |= rule.labels & {Label.UNTRUSTED, Label.PRIVATE}
        self._tell()
        # A chain that is complete by now was part of the decision, so a person may have
        # approved the call. The others are followed until the call is sent, without counting
        # the call itself, because it cannot be two steps.
        watched = [
            chain.copy()
            for chain in self._chains
            if not chain.complete and chain.rule.steps[-1].matches(call.name, rule.labels)
        ]
        running = RunningCall(call.name, watched)
        for chain in self._all_progress():
            chain.start(call.name)
        self._waiting.add(running)
        return running

    def let_through(self, call: ToolCall) -> "RunningCall":
        """For a denied call that runs because the gateway only watches.

        With this policy it would not have run, so it must not influence later decisions.
        """
        return RunningCall(call.name, [], counted=False)

    def completed_since(self, running: "RunningCall") -> Decision | None:
        """Deny a recorded call if other calls have meanwhile made it the end of a chain."""
        for chain in running.watched:
            if chain.complete:
                return Decision(
                    action=Action.DENY,
                    rule=f"chain:{chain.rule.name}",
                    reason=(
                        "Another call ran first, so this call would now complete the restricted "
                        f"chain '{chain.rule.name}'."
                    ),
                )
        return None

    def record_sent(self, running: "RunningCall") -> None:
        """Stop watching for `completed_since`."""
        self._waiting.discard(running)
        running.watched.clear()

    def record_end(self, running: "RunningCall") -> None:
        """Remember that a call can have no effect any more.

        Leave this out if it is not known, for example after a lost connection.
        """
        self.record_sent(running)
        if not running.counted:
            return
        for chain in self._all_progress():
            chain.end(running.tool)

    def _all_progress(self) -> list[ChainProgress]:
        return [*self._chains, *(chain for call in self._waiting for chain in call.watched)]

    def record_private(self, tool: str | None = None) -> None:
        """Remember that a result of the tool held private data, whatever its labels say."""
        self._record_detected(Label.PRIVATE, tool)

    def record_untrusted(self, tool: str | None = None) -> None:
        """Remember that the agent saw text that looks like an attack."""
        self._record_detected(Label.UNTRUSTED, tool)

    def record_untrusted_description(self, tool: str) -> None:
        """Like `record_untrusted`, but listing the same tool again is not a new chain step."""
        self._seen.add(Label.UNTRUSTED)
        self._tell()
        if tool not in self._flagged_descriptions:
            self._flagged_descriptions.add(tool)
            self._record_detected(Label.UNTRUSTED, None)

    def _record_detected(self, label: Label, tool: str | None) -> None:
        self._seen.add(label)
        self._tell()
        rule = self._policy.tools.get(tool) if tool is not None else None
        if rule is not None and label in rule.labels:
            return  # The call itself could already count for this label while it was running.
        for chain in self._all_progress():
            chain.detect(label)

    @property
    def injection(self) -> InjectionRule:
        return self._policy.detection.injection

    def result_size(self, tool: str) -> ResultSize:
        """The limits for a result of this tool."""
        rule = self._policy.tools.get(tool)
        own = rule.result_size.model_dump(exclude_none=True) if rule is not None else {}
        return self._policy.result_size.model_copy(update=own)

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

    def _check_destructive(self, rule: ToolRule) -> Decision | None:
        action = self._policy.destructive.after_untrusted
        if (
            action is Action.ALLOW
            or Label.DESTRUCTIVE not in rule.labels
            or Label.UNTRUSTED not in self._seen
        ):
            return None
        return Decision(
            action=action,
            rule="destructive_after_untrusted",
            reason=(
                "This session has handled untrusted content, which may have asked for this "
                "destructive call."
            ),
        )

    def _check_chains(self, rule: ToolRule, call: ToolCall) -> list[Decision]:
        return [
            Decision(
                action=chain.rule.action,
                rule=f"chain:{chain.rule.name}",
                reason=f"This call would complete the restricted chain '{chain.rule.name}'.",
            )
            for chain in self._chains
            if chain.complete and chain.rule.steps[-1].matches(call.name, rule.labels)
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


@dataclass(frozen=True, eq=False)
class RunningCall:
    """A call that was allowed and has not ended yet."""

    tool: str
    watched: list[ChainProgress]
    counted: bool = True  # Whether the session remembers it.


def _destination_problem(rule: ToolRule, call: ToolCall) -> str | None:
    """Return None if the data can only go to trusted destinations, or else what to tell.

    The policy names every argument of such a tool, so no other one can hold a destination.
    """
    if not rule.has_trusted_destinations:
        return ""
    found = False
    for name, constraint in rule.arguments.items():
        value = call.arguments.get(name)
        if is_left_out(value):
            continue
        if constraint.trusted is None:
            if has_link(value):
                return f"Argument '{name}' seems to contain a link, which can carry data elsewhere."
        elif is_trusted(value, constraint.trusted):
            found = True
        else:
            return f"Argument '{name}' has a destination that the policy does not trust."
    return None if found else "The call does not name a destination."


def _matches(pattern: str, value: Any) -> bool:
    if isinstance(value, str):
        return re.fullmatch(pattern, value) is not None
    if isinstance(value, list):
        return bool(value) and all(
            isinstance(item, str) and re.fullmatch(pattern, item) is not None for item in value
        )
    return False
