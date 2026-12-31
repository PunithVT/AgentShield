"""Request and response bodies of the HTTP API."""

from datetime import datetime
from typing import Annotated, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints

from bufferstop.approval import MAX_ARGUMENTS, MAX_TIMEOUT, MIN_TIMEOUT, ApprovalStatus
from bufferstop.models import Action


def _no_nul(value: str) -> str:
    if "\x00" in value:
        # PostgreSQL cannot store it.
        raise ValueError("must not contain NUL characters")
    return value


Name = Annotated[str, StringConstraints(max_length=200), AfterValidator(_no_nul)]
ShortText = Annotated[str, StringConstraints(min_length=1, max_length=100), AfterValidator(_no_nul)]
Reason = Annotated[str, StringConstraints(max_length=2000), AfterValidator(_no_nul)]
Arguments = Annotated[str, StringConstraints(max_length=MAX_ARGUMENTS), AfterValidator(_no_nul)]


class NewEvent(BaseModel):
    session: ShortText
    tool: Name
    argument_names: list[Name] = Field(max_length=200)
    action: Action
    rule: ShortText
    reason: Reason
    session_labels: list[ShortText] = Field(max_length=20)


class Event(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    time: datetime
    session: str
    tool: str
    argument_names: list[str]
    action: Action
    rule: str
    reason: str
    session_labels: list[str]


class EventPage(BaseModel):
    items: list[Event]
    next_before: int | None


class NewApproval(BaseModel):
    session: ShortText
    tool: Name
    arguments: Arguments
    rule: ShortText
    reason: Reason
    timeout_seconds: int = Field(strict=True, ge=MIN_TIMEOUT, le=MAX_TIMEOUT)


class ApprovalState(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: str
    status: ApprovalStatus
    expires_at: datetime


class Approval(ApprovalState):
    session: str
    tool: str
    arguments: str | None
    rule: str
    reason: str
    created_at: datetime
    decided_at: datetime | None


class ApprovalList(BaseModel):
    items: list[Approval]


class NewStop(BaseModel):
    stopped: bool = Field(strict=True)


class StopState(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    stopped: bool
    changed_at: datetime | None


class NewDecision(BaseModel):
    decision: Literal["approve", "deny"]
