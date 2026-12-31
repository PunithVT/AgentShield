"""MCP proxy: looks like a tool server to the agent and a client to the real one.

Only tools are proxied. Resources and prompts are not exposed, so they cannot be
used to get around the policy.
"""

import logging
from typing import Any

from mcp import Client
from mcp.server.context import ServerRequestContext
from mcp.server.lowlevel import Server
from mcp.types import (
    CallToolRequestParams,
    CallToolResult,
    ListToolsResult,
    PaginatedRequestParams,
    TextContent,
)

from agentshield.audit import AuditLog
from agentshield.models import Action, ToolCall
from agentshield.policy import PolicyEngine

logger = logging.getLogger(__name__)


def create_proxy(upstream: Client, engine: PolicyEngine, audit: AuditLog) -> Server[Any]:
    """Create a proxy for one agent session. `upstream` must already be connected."""

    async def list_tools(
        _: ServerRequestContext[Any], params: PaginatedRequestParams | None
    ) -> ListToolsResult:
        result = await upstream.list_tools(cursor=params.cursor if params else None)
        visible = [tool for tool in result.tools if engine.is_visible(tool.name)]
        return result.model_copy(update={"tools": visible})

    async def call_tool(
        _: ServerRequestContext[Any], params: CallToolRequestParams
    ) -> CallToolResult:
        try:
            call = ToolCall(name=params.name, arguments=params.arguments or {})
            decision = engine.evaluate(call)
            audit.write(call, decision, engine.seen)
        except Exception:
            logger.exception("Security check failed; denying the call")
            return _blocked("The security check failed, so the call was denied.")

        if decision.action is Action.REQUIRE_APPROVAL:
            # There is no approval channel yet, so these calls do not run.
            return _blocked(f"Approval required: {decision.reason}")
        if decision.action is not Action.ALLOW:
            return _blocked(decision.reason)

        engine.record(call)
        try:
            return await upstream.call_tool(call.name, call.arguments)
        except Exception:
            logger.exception("Tool server failed")
            return _error("The tool server failed to complete the call.")

    return Server("agentshield", on_list_tools=list_tools, on_call_tool=call_tool)


def _blocked(reason: str) -> CallToolResult:
    return _error(f"Blocked by AgentShield. {reason}")


def _error(text: str) -> CallToolResult:
    return CallToolResult(content=[TextContent(type="text", text=text)], is_error=True)
