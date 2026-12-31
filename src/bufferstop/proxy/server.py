"""MCP proxy: looks like a tool server to the agent and a client to the real one.

Only tools are proxied. Resources and prompts are not exposed, so they cannot be
used to get around the policy.
"""

import asyncio
import logging
from typing import Any

import anyio
from mcp import Client, MCPError
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.types import (
    INTERNAL_ERROR,
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)

from bufferstop.approval import ApprovalError, ApprovalStatus, Approver
from bufferstop.audit import AuditLog
from bufferstop.models import Action, Decision, ToolCall
from bufferstop.policy import PolicyEngine
from bufferstop.proxy.results import check_description, check_result

logger = logging.getLogger(__name__)

_ANSWERS = {
    ApprovalStatus.APPROVED: Decision(
        action=Action.ALLOW, rule="approved_by_human", reason="Approved by a person."
    ),
    ApprovalStatus.DENIED: Decision(
        action=Action.DENY, rule="denied_by_human", reason="Denied by a person."
    ),
    ApprovalStatus.EXPIRED: Decision(
        action=Action.DENY, rule="approval_expired", reason="Nobody approved the call in time."
    ),
}
_CANCELLED = Decision(
    action=Action.DENY,
    rule="approval_cancelled",
    reason="The agent stopped waiting for approval, so the call did not run.",
)


def create_proxy(
    upstream: Client, engine: PolicyEngine, audit: AuditLog, approver: Approver | None = None
) -> Server[Any]:
    """Create a proxy for one agent session. `upstream` must already be connected.

    Without an approver, calls that need approval are blocked.
    """

    flagged: set[str] = set()  # Tools whose description was already logged.

    async def list_tools(
        _: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        try:
            result = await upstream.list_tools(cursor=params.cursor if params else None)
        except Exception as exc:
            _log_failure("Could not list the tools", exc)
            raise MCPError(INTERNAL_ERROR, "The tool server failed to list its tools.") from None
        visible = [tool for tool in result.tools if engine.is_visible(tool.name)]
        try:
            for tool in visible:
                seen = engine.seen
                decision = check_description(tool, engine)
                if decision is not None and tool.name not in flagged:
                    with anyio.CancelScope(shield=True):
                        await audit.write(ToolCall(name=tool.name, arguments={}), decision, seen)
                    flagged.add(tool.name)
        except Exception as exc:
            _log_failure("Could not check the tool descriptions", exc)
            raise MCPError(INTERNAL_ERROR, "The tools could not be checked.") from None
        return result.model_copy(update={"tools": visible})

    async def call_tool(
        _: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        try:
            call = ToolCall(name=params.name, arguments=params.arguments or {})
            refusal = await _authorize(call, engine, audit, approver)
        except Exception as exc:
            _log_failure("Security check failed; denying the call", exc)
            return _blocked("The security check failed, so the call was denied.")
        if refusal is not None:
            return _blocked(refusal)

        try:
            result = await upstream.call_tool(call.name, call.arguments)
        except Exception as exc:
            _log_failure("Tool server failed", exc)
            return _error("The tool server failed to complete the call.")

        try:
            seen = engine.seen
            result, decision = check_result(result, engine)
            if decision is not None:
                with anyio.CancelScope(shield=True):
                    await audit.write(call, decision, seen)
        except Exception as exc:
            _log_failure("Result check failed; withholding the result", exc)
            return _blocked("The tool ran, but its result could not be checked and was withheld.")
        if decision is not None and decision.action is Action.DENY:
            return _blocked(decision.reason)
        return result

    return Server("bufferstop", on_list_tools=list_tools, on_call_tool=call_tool)


async def _authorize(
    call: ToolCall, engine: PolicyEngine, audit: AuditLog, approver: Approver | None
) -> str | None:
    """Return None if the call may run, or the reason it may not."""
    decision = await _settle(call, engine, audit, None)
    if decision.action is Action.REQUIRE_APPROVAL:
        if approver is None:
            return f"Approval required: {decision.reason}"
        try:
            answer = _ANSWERS[await approver.ask(call, decision)]
        except ApprovalError as exc:
            answer = Decision(action=Action.DENY, rule="approval_failed", reason=str(exc))
        except asyncio.CancelledError:
            try:
                await _settle(call, engine, audit, (decision, _CANCELLED))
            except Exception as exc:
                _log_failure("Could not log a cancelled approval", exc)
            raise
        decision = await _settle(call, engine, audit, (decision, answer))
    return None if decision.action is Action.ALLOW else decision.reason


async def _settle(
    call: ToolCall,
    engine: PolicyEngine,
    audit: AuditLog,
    approval: tuple[Decision, Decision] | None,
) -> Decision:
    """Decide with the session as it is now, and log the decision.

    An allowed call's labels are recorded before the first await. Otherwise a parallel
    call could be judged while the log is being written, without knowing about this one.
    If logging then fails, the labels stay: that can only make the session stricter.
    """
    seen = engine.seen
    decision = engine.evaluate(call)
    if approval is not None:
        decision = _apply_answer(*approval, decision)
    if decision.action is Action.ALLOW:
        engine.record(call)
    # Shielded, or an agent could cancel its request to keep a denied call out of the log.
    with anyio.CancelScope(shield=True):
        await audit.write(call, decision, seen)
    return decision


def _apply_answer(asked: Decision, answer: Decision, current: Decision) -> Decision:
    """Combine the person's answer with the policy, which may have changed its mind."""
    if answer.action is not Action.ALLOW:
        return answer
    if current.action is Action.DENY:
        return current
    if current.action is Action.REQUIRE_APPROVAL and current.rule != asked.rule:
        return Decision(
            action=Action.DENY,
            rule="approval_outdated",
            reason="The session changed while waiting, so the approval no longer applies.",
        )
    return answer


def _log_failure(what: str, exc: Exception) -> None:
    # Only the type: messages and tracebacks can quote what a tool was sent or returned.
    logger.error("%s (%s)", what, type(exc).__name__)


def _blocked(reason: str) -> CallToolResult:
    return _error(f"Blocked by Bufferstop. {reason}")


def _error(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
