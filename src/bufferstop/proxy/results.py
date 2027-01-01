"""Checks what a tool returned before the agent sees it."""

import json
from typing import Any

from mcp.types import CallToolResult, Tool

from bufferstop.detectors import find_in_value, redact_value
from bufferstop.detectors.classifier import looks_like_injection
from bufferstop.detectors.injection import find_injection_in_value
from bufferstop.models import Action, Decision
from bufferstop.policy import InjectionAction, PolicyEngine, ResultAction, ResultSize


def check_result(
    tool: str, result: CallToolResult, engine: PolicyEngine
) -> tuple[CallToolResult, Decision | None]:
    """Return the result to pass on, and a decision to log if anything was found.

    Of images, audio and other encoded files, only the size is checked.
    """
    data = result.model_dump(mode="json", by_alias=True, exclude_none=True)
    files = _take_files(data)
    too_large = _check_size(data, files, engine.result_size(tool))
    if too_large is not None:
        # First, because looking through a huge result would hold up every other call.
        return result, too_large

    checks = engine.result_checks()
    look_for_injection = engine.injection.in_results is not InjectionAction.ALLOW
    if not checks and not look_for_injection:
        return result, None

    injection = find_injection_in_value(data) if look_for_injection else frozenset()
    if injection:
        engine.record_untrusted(tool)
        if engine.injection.in_results is InjectionAction.DENY:
            reason = (
                "The tool ran, but its result was withheld. It seems to contain instructions "
                f"for the agent: {_names(injection)}."
            )
            return result, Decision(action=Action.DENY, rule="injection_in_result", reason=reason)
    elif look_for_injection and engine.injection.classifier and looks_like_injection(data):
        engine.record_untrusted(tool)
        injection = frozenset({"classifier"})

    denied = find_in_value(data, checks.get(ResultAction.DENY, frozenset()))
    if denied:
        reason = f"The tool ran, but its result was withheld. It contained: {_names(denied)}."
        return result, Decision(action=Action.DENY, rule="sensitive_result", reason=reason)

    data, removed = redact_value(data, checks.get(ResultAction.REDACT, frozenset()))
    private = find_in_value(data, checks.get(ResultAction.MARK_PRIVATE, frozenset()))
    rule, reasons = "", []
    if private:
        engine.record_private(tool)
        rule = "sensitive_result"
        reasons.append(
            f"The session now counts as private. The result contained: {_names(private)}."
        )
    if removed:
        for index, value in files:
            holder, field = _file_field(data["content"][index])
            holder[field] = value
        result = CallToolResult.model_validate(data)
        rule = "sensitive_result_redacted"
        reasons.insert(0, f"Removed from the result: {_names(removed)}.")
    if injection:
        rule = "injection_in_result"
        reasons.insert(
            0,
            "The session now counts as untrusted. The result seems to contain instructions "
            f"for the agent: {_names(injection)}.",
        )
    if not reasons:
        return result, None
    return result, Decision(action=Action.ALLOW, rule=rule, reason=" ".join(reasons))


def check_description(tool: Tool, engine: PolicyEngine) -> Decision | None:
    """Look for instructions hidden in a tool's description, and return a decision to log."""
    if engine.injection.in_tool_descriptions is InjectionAction.ALLOW:
        return None
    data = tool.model_dump(mode="json", by_alias=True, exclude_none=True)
    # Honest descriptions often tell the agent which tool to call first.
    found = find_injection_in_value(data) - {"tool_request"}
    if not found:
        return None
    engine.record_untrusted_description(tool.name)
    reason = (
        "The session now counts as untrusted. The tool's description seems to contain "
        f"instructions for the agent: {_names(found)}."
    )
    return Decision(action=Action.ALLOW, rule="injection_in_description", reason=reason)


def _check_size(
    data: dict[str, Any], files: list[tuple[int, str]], limit: ResultSize
) -> Decision | None:
    # Many servers send the same data twice, as text and structured. Agents read only one.
    structured = data.get("structuredContent")
    rest = {key: value for key, value in data.items() if key != "structuredContent"}
    text = max(len(json.dumps(part, ensure_ascii=False)) for part in (structured, rest))
    encoded = sum(len(value) for _, value in files)
    for size, most, what in ((text, limit.text, "text"), (encoded, limit.files, "encoded files")):
        if size > most:
            return Decision(
                action=Action.DENY,
                rule="result_too_large",
                reason=(
                    f"The tool ran, but its result was withheld. It held about {size:,} characters "
                    f"of {what}, and the limit is {most:,}. Ask for less at once, for example "
                    "with a filter or a smaller page."
                ),
            )
    return None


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
