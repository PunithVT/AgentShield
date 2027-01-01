"""Recognises a call that failed because the tool server asked for something in the middle.

A server can ask for an answer from the user, for text from the agent's model, or for the
agent's folders. The gateway offers none of these: each is a way around the policy, because
the question reaches the user or the model unchecked, and so does the answer the server.
"""

from mcp import MCPError
from mcp.types import INVALID_PARAMS, INVALID_REQUEST, MISSING_REQUIRED_CLIENT_CAPABILITY

from bufferstop.models import Action, Decision

# What the SDK's client answers to a request that it has no handler for.
_REFUSALS = ("Elicitation not supported", "Sampling not supported", "List roots not supported")
_WEB_PAGE = "Elicitation mode 'url' not supported"

INPUT_REFUSED = Decision(
    action=Action.DENY,
    rule="input_request_refused",
    reason=(
        "The tool server asked for more input in the middle of the call, which is not allowed. "
        "The call did not finish, but part of it may have taken effect."
    ),
)


def asked_for_input(exc: Exception) -> bool:
    """A server can also cause this error without asking. That only changes the reason."""
    if not isinstance(exc, MCPError):
        return False
    # A careful server checks first what its client offers, and then does not ask.
    return (
        exc.code == MISSING_REQUIRED_CLIENT_CAPABILITY
        or (exc.code == INVALID_REQUEST and exc.message in _REFUSALS)
        or (exc.code == INVALID_PARAMS and exc.message == _WEB_PAGE)
    )
