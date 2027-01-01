"""Types shared by the policy engine, the proxy and the audit log."""

from enum import StrEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class Action(StrEnum):
    ALLOW = "allow"
    DENY = "deny"
    REQUIRE_APPROVAL = "require_approval"


class Label(StrEnum):
    """What a tool does. Labels drive the data-flow and destructive-call rules."""

    UNTRUSTED = "untrusted"  # Returns content an attacker may have written.
    PRIVATE = "private"  # Returns sensitive data.
    EXTERNAL = "external"  # Can send data outside the trust boundary.
    DESTRUCTIVE = "destructive"  # Changes or deletes something, or runs code.


class ToolCall(BaseModel):
    model_config = ConfigDict(frozen=True)

    name: str
    arguments: dict[str, Any] = Field(default_factory=dict)


class Decision(BaseModel):
    model_config = ConfigDict(frozen=True)

    action: Action
    rule: str
    reason: str
