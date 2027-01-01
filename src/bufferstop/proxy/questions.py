"""Passes a tool server's question to the person, and the answer back, if the policy allows it.

A server can only send a form. Requests for the agent's model or folders, and for opening a web
page, are always refused.
"""

import asyncio
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from mcp.client.session import ClientRequestContext
from mcp.server.context import ServerRequestContext
from mcp.types import (
    INVALID_REQUEST,
    CallToolResult,
    ClientCapabilities,
    ElicitationCapability,
    ElicitRequest,
    ElicitRequestFormParams,
    ElicitRequestParams,
    ElicitResult,
    ErrorData,
    FormElicitationCapability,
    InputRequiredResult,
    TextContent,
)
from mcp_types.version import is_version_at_least

from bufferstop.detectors import Category
from bufferstop.detectors.fold import fold
from bufferstop.detectors.links import has_link
from bufferstop.models import Action, Decision, ToolCall
from bufferstop.policy import PolicyEngine
from bufferstop.proxy.results import check_result
from bufferstop.text import escape_hidden
from bufferstop.watch import would

FORMS_ONLY = ElicitationCapability(form=FormElicitationCapability())
TIMEOUT = 300  # Seconds to wait for an answer.
_MAX_QUESTIONS = 5  # In one call, so that nobody is worn down until they give in.
_MAX_LENGTH = 10_000
_KEY = "question"
_RETURNS_QUESTIONS = "2026-07-28"  # Since this version a question is returned like a result.
_ASKS_FOR_SECRET = re.compile(
    r"pass[ _-]?(?:word|code|phrase)|api[ _-]?key|(?:private|secret|access)[ _-]?key|secret|token"
    r"|credential|recovery[ _-]?(?:code|phrase)"
    r"|\bpin\b|\botp\b|one[ _-]time|\bcvv\b|card[ _-]?number",
    re.IGNORECASE,
)

Deliver = Callable[[ElicitRequestFormParams], Awaitable[ElicitResult]]
Ask = Callable[[ElicitRequestFormParams], Awaitable[ElicitResult | ErrorData]]


def _refusal(rule: str, reason: str) -> Decision:
    return Decision(action=Action.DENY, rule=rule, reason=reason)


_NO_WAY_TO_ASK = _refusal(
    "question_not_delivered",
    "The tool server asked a question, but the agent's program cannot show one to a person.",
)
_NO_ANSWER = _refusal(
    "question_not_delivered", "The tool server asked a question, and no answer came back."
)
_TOO_MANY = _refusal("question_refused", "The tool server asked too many questions in one call.")
_FAILED = _refusal("check_failed", "The check of a question failed, so it was refused.")
_ASKED = Decision(
    action=Action.ALLOW, rule="question_asked", reason="The tool server's question was passed on."
)
_ANSWERED = Decision(
    action=Action.ALLOW, rule="question_answered", reason="The answer was passed to the server."
)
_DECLINED = Decision(
    action=Action.ALLOW, rule="question_declined", reason="The question was not answered."
)


class QuestionRouter:
    """Finds the call that a question from one tool server belongs to."""

    def __init__(self) -> None:
        self._running: list[Ask | None] = []
        self._current: ContextVar[Ask | None] = ContextVar("current", default=None)

    @contextmanager
    def during(self, ask: Ask | None) -> Iterator[None]:
        """Without `ask`, the call may not ask, but it still counts as running."""
        self._running.append(ask)
        token = self._current.set(ask)
        try:
            yield
        finally:
            self._current.reset(token)
            self._running.remove(ask)

    async def __call__(
        self, context: ClientRequestContext, params: ElicitRequestParams
    ) -> ElicitResult | ErrorData:
        ask = self._current.get()
        if ask is None and len(self._running) == 1:
            # Older protocol versions do not say which call a question belongs to.
            ask = self._running[0]
        if ask is None or not isinstance(params, ElicitRequestFormParams):
            return ErrorData(code=INVALID_REQUEST, message="Elicitation not supported")
        return await ask(params)


class Interview:
    """The questions of one call, with a check before each is asked and answered."""

    def __init__(
        self,
        call: ToolCall,
        deliver: Deliver | None,
        engine: PolicyEngine,
        log: Callable[[Decision], Awaitable[None]],
        stopped: Callable[[], Awaitable[Decision | None]],
        watch: bool,
    ) -> None:
        self._call = call
        self._deliver = deliver
        self._engine = engine
        self._log = log
        self._stopped = stopped
        self._watch = watch
        self._asked = 0
        self._one_at_a_time = asyncio.Lock()
        self.refused: Decision | None = None  # The last refusal, to tell the agent why.

    async def ask(self, params: ElicitRequestFormParams) -> ElicitResult | ErrorData:
        async with self._one_at_a_time:
            try:
                answer = await self._ask(params)
                if isinstance(answer, Decision):
                    await self._log(answer)
            except Exception:
                answer = _FAILED
            if isinstance(answer, Decision):
                self.refused = answer
                return ErrorData(code=INVALID_REQUEST, message="The question was refused")
            return answer

    async def _ask(self, params: ElicitRequestFormParams) -> ElicitResult | Decision:
        # This only names the version of the schema language, with a link.
        form = {key: value for key, value in params.requested_schema.items() if key != "$schema"}
        params = params.model_copy(update={"requested_schema": form})
        self._asked += 1
        if self._asked > _MAX_QUESTIONS:
            return _TOO_MANY
        if self._deliver is None:
            return _NO_WAY_TO_ASK
        problem = await self._enforce(check_question(self._call.name, params, self._engine))
        if problem is None:
            problem = await self._stopped()
        if problem is not None:
            return problem
        await self._log(_ASKED)
        try:
            async with asyncio.timeout(TIMEOUT):
                answer = await self._deliver(
                    ElicitRequestFormParams(
                        message=f"The tool '{escape_hidden(self._call.name)}' asks: "
                        + "\n".join(map(escape_hidden, params.message.split("\n"))),
                        requested_schema=params.requested_schema,
                    )
                )
        except Exception:
            return _NO_ANSWER
        if answer.action != "accept":
            await self._log(_DECLINED)
            return ElicitResult(action=answer.action)
        content = answer.content or {}
        problem = await self._enforce(
            self._engine.evaluate_answer(self._call.name, content, params.requested_schema)
        )
        if problem is not None:
            return problem
        await self._log(_ANSWERED)
        # Last, because writing the log takes time.
        return await self._stopped() or ElicitResult(action="accept", content=content)

    async def _enforce(self, finding: Decision | None) -> Decision | None:
        """Return the finding if it stops the question. Otherwise log it and go on."""
        if finding is None:
            return None
        if self._watch:
            finding = would(finding)
        if finding.action is Action.DENY:
            return finding
        await self._log(finding)
        return None


def check_question(
    tool: str, params: ElicitRequestFormParams, engine: PolicyEngine
) -> Decision | None:
    """Look for tricks in a question before a person sees it. Return a decision to log."""
    schema = params.requested_schema
    fields = schema.get("properties")
    if not isinstance(fields, dict) or not all(isinstance(each, dict) for each in fields.values()):
        return _refusal("question_refused", "The tool server sent a form that is not valid.")
    if len(params.message) + len(json.dumps(schema)) > _MAX_LENGTH:
        return _refusal("question_refused", "The tool server's question is too long.")
    whole = [params.message, schema]
    if has_link(whole):
        return _refusal("question_refused", "The tool server's question contains a link.")
    words = json.dumps(schema, ensure_ascii=False).replace("\\n", " ")
    if escape_hidden(words) != words or "\\u" in words:
        return _refusal("question_refused", "The tool server's form contains hidden characters.")
    if not engine.accepts(tool, Category.SECRETS) and _ASKS_FOR_SECRET.search(
        fold(f"{params.message} {words}")[0]
    ):
        return _refusal(
            "question_asks_for_secret", "The tool server seems to ask for a password or key."
        )
    # The agent's program may also show the question to the model, like a result.
    shown = CallToolResult(
        content=[TextContent(type="text", text=params.message)], structured_content=schema
    )
    checked, finding = check_result(tool, shown, engine)
    if finding is None:
        return None
    if finding.action is Action.DENY or checked is not shown:
        reason = "The tool server's question contains data that may not be passed on."
        return _refusal(finding.rule, reason)
    return finding.model_copy(update={"reason": f"In a question: {finding.reason}"})


def can_ask(ctx: ServerRequestContext[Any]) -> bool:
    return ctx.session.check_client_capability(ClientCapabilities(elicitation=FORMS_ONLY))


def returns_questions(ctx: ServerRequestContext[Any]) -> bool:
    return is_version_at_least(ctx.protocol_version, _RETURNS_QUESTIONS)


def deliver_directly(ctx: ServerRequestContext[Any]) -> Deliver:
    """For older protocol versions: ask while the agent waits for the result."""

    async def deliver(params: ElicitRequestFormParams) -> ElicitResult:
        return await ctx.session.elicit_form(
            params.message, params.requested_schema, ctx.request_id
        )

    return deliver


class HeldCalls:
    """Calls that wait while the agent's program gets an answer and then sends the call again."""

    def __init__(self) -> None:
        self._waiting: dict[str, _HeldCall] = {}

    async def start(
        self,
        call: ToolCall,
        run: Callable[[Deliver], Awaitable[CallToolResult]],
        on_end: Callable[[], None],
    ) -> CallToolResult | InputRequiredResult:
        held = _HeldCall(call, run)
        held.task.add_done_callback(lambda _: on_end())
        return await self._follow(held)

    async def resume(
        self, call: ToolCall, state: str, answer: object
    ) -> CallToolResult | InputRequiredResult | None:
        """Go on with the answer, or return None if this call does not wait for one."""
        held = self._waiting.get(state)
        if held is None or held.call != call or held.task.done():
            return None
        del self._waiting[state]
        held.answer(answer if isinstance(answer, ElicitResult) else ElicitResult(action="cancel"))
        return await self._follow(held)

    async def _follow(self, held: "_HeldCall") -> CallToolResult | InputRequiredResult:
        question = await held.next()
        if not isinstance(question, ElicitRequestFormParams):
            return question
        state = secrets.token_urlsafe(32)
        self._waiting[state] = held
        held.task.add_done_callback(lambda _: self._waiting.pop(state, None))
        return InputRequiredResult(
            input_requests={_KEY: ElicitRequest(params=question)}, request_state=state
        )


def answer_in(responses: dict[str, Any] | None) -> object:
    return (responses or {}).get(_KEY)


class _HeldCall:
    """Runs in a task of its own, because it outlives the request that started it."""

    def __init__(self, call: ToolCall, run: Callable[[Deliver], Awaitable[CallToolResult]]) -> None:
        self.call = call
        self._questions: asyncio.Queue[ElicitRequestFormParams] = asyncio.Queue()
        self._answer: asyncio.Future[ElicitResult] | None = None
        self.task = asyncio.ensure_future(run(self._deliver))

    def answer(self, answer: ElicitResult) -> None:
        if self._answer is not None and not self._answer.done():
            self._answer.set_result(answer)

    async def next(self) -> CallToolResult | ElicitRequestFormParams:
        """Wait for the next question or the result. Ends the call if the agent gives up."""
        question = asyncio.ensure_future(self._questions.get())
        try:
            await asyncio.wait({self.task, question}, return_when=asyncio.FIRST_COMPLETED)
        except asyncio.CancelledError:
            self.task.cancel()
            raise
        finally:
            if not question.done():
                question.cancel()
        return self.task.result() if self.task.done() else question.result()

    async def _deliver(self, params: ElicitRequestFormParams) -> ElicitResult:
        self._answer = asyncio.get_running_loop().create_future()
        self._questions.put_nowait(params)
        return await self._answer
