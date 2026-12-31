"""Checks what a tool returned before the agent sees it."""

from typing import Any

from mcp.types import CallToolResult

from agentshield.detectors import find_in_value, redact_value
from agentshield.models import Action, Decision
from agentshield.policy import PolicyEngine, ResultAction


def check_result(
    result: CallToolResult, engine: PolicyEngine
) -> tuple[CallToolResult, Decision | None]:
    """Return the result to pass on, and a decision to log if anything was found.

    Images, audio and other encoded files are passed on unchecked.
    """
    checks = engine.result_checks()
    if not checks:
        return result, None
    data = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    files = _take_files(data)

    denied = find_in_value(data, checks.get(ResultAction.DENY, frozenset()))
    if denied:
        reason = f"The tool ran, but its result was withheld. It contained: {_names(denied)}."
        return result, Decision(action=Action.DENY, rule="sensitive_result", reason=reason)

    data, removed = redact_value(data, checks.get(ResultAction.REDACT, frozenset()))
    private = find_in_value(data, checks.get(ResultAction.MARK_PRIVATE, frozenset()))
    if private:
        engine.record_private()
    if removed:
        for index, value in files:
            holder, field = _file_field(data["content"][index])
            holder[field] = value
        reason = f"Removed from the result: {_names(removed)}."
        if private:
            reason += f" The session now counts as private, because of: {_names(private)}."
        decision = Decision(action=Action.ALLOW, rule="sensitive_result_redacted", reason=reason)
        return CallToolResult.model_validate(data), decision
    if private:
        reason = f"The session now counts as private. The result contained: {_names(private)}."
        return result, Decision(action=Action.ALLOW, rule="sensitive_result", reason=reason)
    return result, None


def _take_files(data: dict[str, Any]) -> list[tuple[int, str]]:
    """Remove base64 data, which is slow to scan and could match by chance."""
    files = []
    for index, item in enumerate(data["content"]):
        holder, field = _file_field(item)
        if field in holder:
            files.append((index, holder.pop(field)))
    return files


def _file_field(item: dict[str, Any]) -> tuple[dict[str, Any], str]:
    return (item["resource"], "blob") if item["type"] == "resource" else (item, "data")


def _names(kinds: frozenset[str]) -> str:
    return ", ".join(sorted(kinds))
