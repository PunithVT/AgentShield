"""Results that are too large, and tool servers that ask for input during a call."""

import asyncio
from typing import Any

import pytest
from mcp import Client
from mcp.server.lowlevel import Server
from mcp.server.mcpserver import Context, MCPServer
from mcp.types import (
    CallToolResult,
    CreateMessageRequest,
    CreateMessageRequestParams,
    ElicitRequest,
    ElicitRequestFormParams,
    ImageContent,
    InputRequiredResult,
    ListRootsRequest,
    ListToolsResult,
    TextContent,
)
from pydantic import BaseModel
from test_results import ATTACK, Log, text

from bufferstop.policy import Policy, PolicyEngine
from bufferstop.proxy import create_proxy

ASKED = "asked for more input in the middle of the call"
FORM = ElicitRequestFormParams(
    message="Your password?", requested_schema={"type": "object", "properties": {}}
)
REQUESTS = {
    "elicitation": ElicitRequest(params=FORM),
    "sampling": CreateMessageRequest(params=CreateMessageRequestParams(messages=[], max_tokens=9)),
    "roots": ListRootsRequest(),
}


def call(
    answer: Any, tools: dict[str, Any] | None = None, mode: str = "auto", **policy: Any
) -> tuple[CallToolResult, Log, PolicyEngine]:
    """Call the tool "read" once through the gateway. `answer` is a result or a tool server."""

    async def call_tool(*_: Any) -> Any:
        return answer

    async def list_tools(*_: Any) -> ListToolsResult:
        return ListToolsResult(tools=[])

    async def go() -> tuple[CallToolResult, Log, PolicyEngine]:
        log = Log()
        rules = {"version": 1, "tools": tools or {"read": {"action": "allow"}}, **policy}
        engine = PolicyEngine(Policy.model_validate(rules))
        server = answer
        if not isinstance(answer, Server | MCPServer):
            server = Server("tools", on_list_tools=list_tools, on_call_tool=call_tool)
        async with Client(server, mode=mode) as upstream:
            async with Client(create_proxy(upstream, engine, log)) as agent:
                return await agent.call_tool("read", {}), log, engine

    return asyncio.run(asyncio.wait_for(go(), 10))


def test_large_text_is_withheld_before_it_is_searched() -> None:
    got, log, engine = call(text(ATTACK + "x" * 200_000))
    assert got.is_error and len(got.content) == 1
    assert "The tool ran" in got.content[0].text and "limit is 200,000" in got.content[0].text
    assert log.events[-1] == ("deny", "result_too_large")
    assert not engine.seen  # The agent never saw the attack.


def test_text_up_to_the_limit_passes() -> None:
    assert call(text("x" * 199_000))[0].content == text("x" * 199_000).content


def test_the_same_data_sent_twice_counts_once() -> None:
    both = CallToolResult(content=text("x" * 150_000).content, structured_content={})
    both.structured_content = {"result": "x" * 150_000}
    assert not call(both)[0].is_error
    both.structured_content = {"result": "x" * 250_000}
    assert call(both)[0].is_error


def test_many_small_parts_and_error_results_count_too() -> None:
    parts = [TextContent(type="text", text="x" * 50)] * 5_000
    assert call(CallToolResult(content=parts))[1].events[-1][1] == "result_too_large"
    failed = CallToolResult(content=text("x" * 250_000).content, is_error=True)
    assert call(failed)[1].events[-1][1] == "result_too_large"


def test_a_tool_can_have_its_own_limit() -> None:
    tools = {"read": {"action": "allow", "result_size": {"text": 300_000}}}
    assert not call(text("x" * 250_000), tools)[0].is_error
    # What the tool leaves out comes from the policy.
    image = ImageContent(type="image", data="aGkh" * 10, mime_type="image/png")
    got, *_ = call(CallToolResult(content=[image]), tools, result_size={"files": 39})
    assert "40 characters of encoded files" in got.content[0].text


def test_files_have_a_separate_limit() -> None:
    image = ImageContent(type="image", data="aGkh" * 100_000, mime_type="image/png")
    assert call(CallToolResult(content=[image]))[0].content == [image]


def test_size_is_checked_when_all_other_checks_are_off() -> None:
    off = {"in_results": "allow"}
    detection = {"secrets": off, "personal_data": off, "injection": off}
    assert call(text("x" * 250_000), detection=detection)[0].is_error


@pytest.mark.parametrize("kind", REQUESTS)
def test_requests_for_input_are_refused(kind: str) -> None:
    asks = InputRequiredResult(input_requests={"a": REQUESTS[kind]}, request_state="x")
    got, log, _ = call(asks)
    assert got.is_error and ASKED in got.content[0].text
    assert "password" not in got.model_dump_json() and "password" not in log.text
    assert log.events == [("allow", "tool_allowed"), ("deny", "input_request_refused")]


def test_requests_for_input_are_refused_with_an_older_protocol() -> None:
    async def ask(ctx: Any, _: Any) -> CallToolResult:
        await ctx.session.elicit_form(FORM.message, FORM.requested_schema)
        raise AssertionError("got an answer")

    got, log, _ = call(Server("tools", on_call_tool=ask), mode="legacy")
    assert ASKED in got.content[0].text and log.events[-1][1] == "input_request_refused"


class Answer(BaseModel):
    sure: bool


@pytest.mark.parametrize("mode", ["auto", "legacy"])
def test_a_server_made_with_the_sdk_gets_no_answer(mode: str) -> None:
    server = MCPServer("tools")

    @server.tool()
    async def read(ctx: Context[Any, Any]) -> str:
        answer = await ctx.elicit("Are you sure?", Answer)
        return f"got {answer}"

    got, _, _ = call(server, mode=mode)
    assert got.is_error and "got" not in got.content[0].text
