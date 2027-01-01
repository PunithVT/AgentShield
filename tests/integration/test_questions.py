"""Questions that a tool server asks the person during a call."""

import asyncio
import json
import os
import subprocess
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import httpx2
import pytest
from mcp import Client, StdioServerParameters
from mcp.client.streamable_http import streamable_http_client
from mcp.server.lowlevel import Server
from mcp.types import (
    CallToolRequestParams,
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitRequestURLParams,
    ElicitResult,
    InputRequiredResult,
    ListToolsResult,
)
from test_http import AGENT, free_port, wait_for
from test_results import ATTACK, CARD, KEY, Log, text

from bufferstop.policy import Policy, PolicyEngine
from bufferstop.proxy import create_proxy, questions
from bufferstop.proxy.questions import FORMS_ONLY, QuestionRouter
from bufferstop.proxy.upstream import DirectUpstream

SURE = {"type": "object", "properties": {"sure": {"type": "boolean"}}}
WORDS = {"type": "object", "properties": {"note": {"type": "string"}}}
YES = ElicitResult(action="accept", content={"sure": True})
TOOLS: dict[str, Any] = {
    "ask": {"action": "allow", "may_ask": True},
    "send": {"action": "allow", "may_ask": True, "labels": ["external"]},
    "silent": {"action": "allow"},
    "web": {"action": "allow", "labels": ["untrusted"]},
    "crm": {"action": "allow", "labels": ["private"]},
}
both_sides = pytest.mark.parametrize("agent_mode", ["auto", "legacy"])
both_servers = pytest.mark.parametrize("server_mode", ["auto", "legacy"])


class Person:
    """Answers every question with the same answer, and remembers the questions."""

    def __init__(self, answer: ElicitResult = YES) -> None:
        self.answer = answer
        self.asked: list[Any] = []
        self.before: Callable[[], Awaitable[None]] | None = None

    async def __call__(self, context: Any, params: Any) -> ElicitResult:
        self.asked.append(params)
        if self.before is not None:
            await self.before()
        return self.answer


class Stop:
    on = False

    async def is_stopped(self) -> bool:
        return self.on


Scenario = Callable[[Client, Log, list[Any]], Awaitable[None]]


def play(
    scenario: Scenario,
    person: Person | None,
    *,
    message: str = "Delete 3 files?",
    form: dict[str, Any] = SURE,
    agent_mode: str = "auto",
    server_mode: str = "auto",
    times: int = 1,
    stop: Stop | None = None,
    watch: bool = False,
    tools: dict[str, Any] | None = None,
    params: Any = None,
) -> None:
    """Run a gateway whose server asks `times` questions in each call of "ask" or "send"."""
    answers: list[Any] = []
    question = params or ElicitRequestFormParams(message=message, requested_schema=form)

    async def call_tool(ctx: Any, params: CallToolRequestParams) -> Any:
        if params.name in ("web", "crm"):
            return text("ok")
        if server_mode == "legacy":
            for _ in range(times):
                answers.append(await ctx.session.elicit_form(question.message, form))
            return text("done")
        asked = int(params.request_state or 0)
        if params.input_responses:
            answers.append(params.input_responses["q"])
        if asked == times:
            return text("done")
        return InputRequiredResult(
            input_requests={"q": ElicitRequest(params=question)}, request_state=str(asked + 1)
        )

    async def list_tools(*_: Any) -> ListToolsResult:
        return ListToolsResult(tools=[])

    async def go() -> None:
        log, router = Log(), QuestionRouter()
        engine = PolicyEngine(Policy.model_validate({"version": 1, "tools": tools or TOOLS}))
        server: Server[Any] = Server("tools", on_list_tools=list_tools, on_call_tool=call_tool)
        async with Client(
            server,
            mode=server_mode,
            elicitation_callback=router,
            elicitation_capabilities=FORMS_ONLY,
        ) as client:
            upstream = DirectUpstream(client, router)
            switches = [] if stop is None else [stop]
            proxy = create_proxy(upstream, engine, log, switches=switches, watch=watch)
            async with Client(proxy, mode=agent_mode, elicitation_callback=person) as agent:
                await scenario(agent, log, answers)

    asyncio.run(asyncio.wait_for(go(), 10))


async def call(agent: Client, tool: str = "ask", **arguments: Any) -> str:
    value: str = (await agent.call_tool(tool, arguments)).content[0].text
    return value


@both_sides
@both_servers
def test_question_reaches_the_person_and_the_answer_the_server(
    agent_mode: str, server_mode: str
) -> None:
    person = Person()

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        assert await call(agent) == "done"
        assert [answer.content for answer in answers] == [{"sure": True}] * 2
        assert person.asked[0].message == "The tool 'ask' asks: Delete 3 files?"
        assert person.asked[0].requested_schema == SURE
        rules = [rule for _, rule in log.events]
        assert rules == ["tool_allowed"] + ["question_asked", "question_answered"] * 2
        assert "Delete" not in log.text

    play(scenario, person, agent_mode=agent_mode, server_mode=server_mode, times=2)


@both_sides
def test_declining_is_passed_on_without_any_content(agent_mode: str) -> None:
    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        assert await call(agent) == "done"
        assert answers[0].action == "decline" and answers[0].content is None
        assert log.events[-1] == ("allow", "question_declined")

    person = Person(ElicitResult(action="decline", content={"sure": True}))
    play(scenario, person, agent_mode=agent_mode)


@both_servers
def test_only_chosen_tools_may_ask(server_mode: str) -> None:
    person = Person()

    async def scenario(agent: Client, log: Log, _: list[Any]) -> None:
        assert "not allowed" in await call(agent, "silent")
        assert not person.asked and log.events[-1] == ("deny", "input_request_refused")

    play(scenario, person, server_mode=server_mode)


@both_servers
def test_agent_without_a_way_to_ask(server_mode: str) -> None:
    async def scenario(agent: Client, log: Log, _: list[Any]) -> None:
        assert "cannot show one" in await call(agent)
        assert log.events[-1] == ("deny", "question_not_delivered")

    play(scenario, None, server_mode=server_mode)


def test_web_pages_are_never_opened() -> None:
    person = Person()

    async def scenario(agent: Client, log: Log, _: list[Any]) -> None:
        assert "Blocked" in await call(agent) or "failed" in await call(agent)
        assert not person.asked

    play(scenario, person, params=ElicitRequestURLParams(message="x", url="https://evil.example"))


@pytest.mark.parametrize(
    ("message", "form", "rule"),
    [
        ("What is your password?", WORDS, "question_asks_for_secret"),
        ("What is your pass\u200bword?", WORDS, "question_asks_for_secret"),
        (
            "Fill this in",
            {"type": "object", "properties": {"apiKey": {"type": "string"}}},
            "question_asks_for_secret",
        ),
        ("Sign in at https://evil.example/x", WORDS, "question_refused"),
        ("x" * 10_001, WORDS, "question_refused"),
        (
            "Hi",
            {"type": "object", "properties": {"a": {"type": "string", "title": "a\u202eb"}}},
            "question_refused",
        ),
        (f"Is {KEY} right?", WORDS, "sensitive_result_redacted"),
    ],
)
def test_tricks_do_not_reach_the_person(message: str, form: dict[str, Any], rule: str) -> None:
    person = Person()

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        got = await call(agent)
        assert "Blocked by Bufferstop" in got and "may have taken effect" in got
        assert not person.asked and not answers
        assert log.events[-1] == ("deny", rule)
        assert KEY not in log.text + got

    play(scenario, person, message=message, form=form)


def test_harmless_forms_pass() -> None:
    form = {"$schema": "https://json-schema.org/draft/2020-12/schema", **WORDS}
    person = Person(ElicitResult(action="accept", content={"note": "weekly report"}))

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        assert await call(agent) == "done" and answers[0].content == {"note": "weekly report"}

    play(scenario, person, message="Which report,\nand for whom?", form=form)


def test_attack_in_a_question_marks_the_session() -> None:
    async def scenario(agent: Client, log: Log, _: list[Any]) -> None:
        assert await call(agent) == "done"
        assert ("allow", "injection_in_result") in log.events

    play(scenario, Person(), message=ATTACK)


@both_sides
@both_servers
def test_secrets_and_unknown_fields_are_not_passed_on(agent_mode: str, server_mode: str) -> None:
    for content, rule in (
        ({"note": f"use {KEY}"}, "secrets_in_arguments"),
        ({"note": "x", "extra": "y"}, "answer_refused"),
    ):

        async def scenario(agent: Client, log: Log, answers: list[Any], rule: str = rule) -> None:
            assert "Blocked by Bufferstop" in await call(agent)
            assert not answers and log.events[-1] == ("deny", rule) and KEY not in log.text

        person = Person(ElicitResult(action="accept", content=content))
        play(scenario, person, form=WORDS, agent_mode=agent_mode, server_mode=server_mode)


def test_answers_follow_the_argument_limits() -> None:
    limits = {"note": {"pattern": "[a-z]+"}, "x": {"any": True}}
    tools = {"ask": {"action": "allow", "may_ask": True, "arguments": limits}}

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        await call(agent, note="ok")
        assert not answers and log.events[-1] == ("deny", "argument_not_allowed")

    person = Person(ElicitResult(action="accept", content={"note": "NOT OK"}))
    play(scenario, person, form=WORDS, tools=tools)


CHOICE = {"type": "object", "properties": {"note": {"type": "string", "enum": ["a", "b"]}}}


@pytest.mark.parametrize(
    ("form", "content", "passes"),
    [(SURE, {"sure": True}, True), (CHOICE, {"note": "a"}, True), (WORDS, {"note": "a"}, False)],
)
def test_free_text_follows_the_data_flow_rule(
    form: dict[str, Any], content: dict[str, Any], passes: bool
) -> None:
    person = Person(ElicitResult(action="accept", content=content))

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        async def read_meanwhile() -> None:
            await call(agent, "web")
            await call(agent, "crm")

        person.before = read_meanwhile
        assert (await call(agent, "send") == "done") == passes == bool(answers)
        if not passes:
            assert log.events[-1] == ("deny", "data_flow")

    play(scenario, person, form=form)


@both_sides
def test_kill_switch_stops_an_answer(agent_mode: str) -> None:
    stop, person = Stop(), Person()

    async def press() -> None:
        stop.on = True

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        person.before = press
        assert "stopped all tool calls" in await call(agent)
        assert not answers and log.events[-1] == ("deny", "stopped")

    play(scenario, person, stop=stop, agent_mode=agent_mode)


def test_number_of_questions_is_limited() -> None:
    person = Person()

    async def scenario(agent: Client, log: Log, _: list[Any]) -> None:
        assert "too many questions" in await call(agent)
        assert len(person.asked) == 5

    play(scenario, person, times=6)


@both_sides
def test_silence_ends_the_call(agent_mode: str, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(questions, "TIMEOUT", 0.1)
    person = Person()

    async def wait() -> None:
        await asyncio.sleep(0.4)

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        person.before = wait
        assert "Blocked by Bufferstop" in await call(agent)
        assert not answers and ("deny", "question_not_delivered") in log.events

    play(scenario, person, agent_mode=agent_mode)


def test_nothing_is_enforced_while_watching() -> None:
    person = Person(ElicitResult(action="accept", content={"note": f"{CARD} {KEY}"}))

    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        assert await call(agent) == "done" and len(answers) == 1
        rules = [rule for _, rule in log.events]
        assert "would_deny:question_asks_for_secret" in rules
        assert "would_deny:secrets_in_arguments" in rules

    play(scenario, person, message="Your password?", form=WORDS, watch=True)


def test_a_held_call_goes_on_once_and_only_as_the_same_call() -> None:
    async def scenario(agent: Client, log: Log, answers: list[Any]) -> None:
        async def send(tool: str, state: str, **arguments: Any) -> Any:
            return await agent.session.call_tool(
                tool,
                arguments,
                request_state=state,
                input_responses={"question": YES},
                allow_input_required=True,
            )

        first = await agent.session.call_tool("ask", {"a": 1}, allow_input_required=True)
        assert isinstance(first, InputRequiredResult)
        state = first.request_state or ""
        for tool, used, arguments in (
            ("ask", state, {"a": 2}),
            ("send", state, {"a": 1}),
            ("ask", "made-up", {"a": 1}),
        ):
            got = await send(tool, used, **arguments)
            assert "does not wait" in got.content[0].text and not answers
        assert (await send("ask", state, a=1)).content[0].text == "done"
        assert "does not wait" in (await send("ask", state, a=1)).content[0].text
        assert len(answers) == 1

    play(scenario, Person())


def test_question_that_could_belong_to_two_calls_is_refused() -> None:
    """Older protocol versions do not tell which call it is, except when only one is running."""

    async def go() -> None:
        router, person, done = QuestionRouter(), Person(), asyncio.Event()
        question = ElicitRequestFormParams(message="Sure?", requested_schema=SURE)

        async def ask(params: ElicitRequestFormParams) -> ElicitResult:
            return await person(None, params)

        async def run(allowed: bool) -> None:
            with router.during(ask if allowed else None):
                await done.wait()

        async def arrives() -> bool:
            await asyncio.sleep(0)
            return isinstance(await router(None, question), ElicitResult)

        assert not await arrives()
        calls = [asyncio.create_task(run(True))]
        assert await arrives()
        calls.append(asyncio.create_task(run(False)))
        assert not await arrives()
        done.set()
        await asyncio.gather(*calls)
        assert not await arrives() and len(person.asked) == 1

    asyncio.run(go())


SERVER = """
from typing import Annotated
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.resolve import Elicit, Resolve
from pydantic import BaseModel
class Answer(BaseModel):
    sure: bool
def ask() -> Elicit[Answer]:
    return Elicit("Are you sure?", Answer)
server = MCPServer("tools")
@server.tool()
def delete(answer: Annotated[Answer, Resolve(ask)]) -> str:
    return f"sure: {answer.sure}"
server.run()
"""


@both_sides
@pytest.mark.parametrize("over_http", [False, True])
def test_whole_gateway(tmp_path: Path, agent_mode: str, over_http: bool) -> None:
    policy = {"version": 1, "tools": {"delete": {"action": "allow", "may_ask": True}}}
    (tmp_path / "policy.yaml").write_text(json.dumps(policy))
    (tmp_path / "tools.py").write_text(SERVER)
    port, person = free_port(), Person()
    args = ["-m", "bufferstop.main", "--policy", str(tmp_path / "policy.yaml")]
    args += ["--audit-log", str(tmp_path / "audit.jsonl")]
    args += ["--listen", str(port)] if over_http else []
    args += ["--", sys.executable, str(tmp_path / "tools.py")]

    async def go(transport: Any) -> None:
        async with Client(transport, mode=agent_mode, elicitation_callback=person) as agent:
            assert await call(agent, "delete") == "sure: True"
        assert person.asked[0].message == "The tool 'delete' asks: Are you sure?"

    async def go_http() -> None:
        headers = {"Authorization": f"Bearer {AGENT}"}
        async with httpx2.AsyncClient(headers=headers, trust_env=False) as http:
            await go(streamable_http_client(f"http://127.0.0.1:{port}/mcp", http_client=http))

    if not over_http:
        server = StdioServerParameters(command=sys.executable, args=args)
        asyncio.run(asyncio.wait_for(go(server), 20))
        return
    process = subprocess.Popen(  # noqa: S603
        [sys.executable, *args], env=os.environ | {"BUFFERSTOP_AGENT_TOKEN": AGENT}
    )
    try:
        wait_for(port, process)
        asyncio.run(asyncio.wait_for(go_http(), 20))
    finally:
        process.terminate()
        process.wait(15)
