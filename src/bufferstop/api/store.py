"""Reads and writes events and approvals."""

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from uuid import uuid4

from sqlalchemy import Engine, func, select, update
from sqlalchemy.orm import Session

from bufferstop.api.database import ApprovalRow, EventRow, StopRow
from bufferstop.api.schemas import (
    Approval,
    ApprovalState,
    Event,
    EventPage,
    NewApproval,
    NewEvent,
    StopState,
)
from bufferstop.approval import ApprovalStatus
from bufferstop.models import Action

MAX_PENDING_PER_SESSION = 20


class NotFoundError(Exception):
    pass


class NotPendingError(Exception):
    pass


class TooManyPendingError(Exception):
    pass


def utc_now() -> datetime:
    return datetime.now(UTC)


class Store:
    """Every approval method first expires old approvals, using the server's clock.

    Errors are raised after the transaction ends, so they never undo that.
    """

    def __init__(self, engine: Engine, clock: Callable[[], datetime] = utc_now) -> None:
        self._engine = engine
        self._clock = clock

    def add_event(self, event: NewEvent) -> Event:
        row = EventRow(time=self._clock(), **event.model_dump(mode="json"))
        with Session(self._engine) as db, db.begin():
            db.add(row)
            db.flush()
            return Event.model_validate(row)

    def list_events(
        self, limit: int, before: int | None, action: Action | None, tool: str | None
    ) -> EventPage:
        query = select(EventRow).order_by(EventRow.id.desc()).limit(limit + 1)
        if before is not None:
            query = query.where(EventRow.id < before)
        if action is not None:
            query = query.where(EventRow.action == action.value)
        if tool is not None:
            query = query.where(EventRow.tool == tool)
        with Session(self._engine) as db:
            items = [Event.model_validate(row) for row in db.scalars(query)]
        more = len(items) > limit
        items = items[:limit]
        return EventPage(items=items, next_before=items[-1].id if more else None)

    def get_stop(self) -> StopState:
        """Raises if the row is missing, so that the gateway blocks calls."""
        with Session(self._engine) as db:
            return StopState.model_validate(db.get_one(StopRow, 1))

    def set_stop(self, stopped: bool) -> StopState:
        with Session(self._engine) as db, db.begin():
            # Locked, so that a stop and a restart at the same moment happen one after
            # the other and neither answers with the other's result.
            row = db.get_one(StopRow, 1, with_for_update=True)
            if row.stopped != stopped:  # Pressing stop twice keeps the time of the first.
                row.stopped = stopped
                row.changed_at = self._clock()
                db.flush()
            return StopState.model_validate(row)

    def add_approval(self, new: NewApproval) -> ApprovalState:
        with Session(self._engine) as db, db.begin():
            if self._engine.dialect.name == "postgresql":
                # Parallel requests could otherwise all count before any of them adds.
                # SQLite already allows one writer at a time.
                db.execute(select(func.pg_advisory_xact_lock(func.hashtext(new.session))))
            now = self._expire_old(db)
            pending = db.scalar(
                select(func.count())
                .select_from(ApprovalRow)
                .where(ApprovalRow.session == new.session, _is_pending)
            )
            created = None
            if (pending or 0) < MAX_PENDING_PER_SESSION:
                row = ApprovalRow(
                    id=str(uuid4()),
                    status=ApprovalStatus.PENDING.value,
                    created_at=now,
                    expires_at=now + timedelta(seconds=new.timeout_seconds),
                    decided_at=None,
                    **new.model_dump(exclude={"timeout_seconds"}),
                )
                db.add(row)
                db.flush()
                created = ApprovalState.model_validate(row)
        if created is None:
            raise TooManyPendingError
        return created

    def get_approval(self, approval_id: str) -> Approval:
        with Session(self._engine) as db, db.begin():
            self._expire_old(db)
            found = _find(db, approval_id)
        if found is None:
            raise NotFoundError
        return found

    def list_approvals(self, limit: int, status: ApprovalStatus | None) -> list[Approval]:
        query = select(ApprovalRow).limit(limit)
        if status is not None:
            query = query.where(ApprovalRow.status == status.value)
        if status is ApprovalStatus.PENDING:
            query = query.order_by(ApprovalRow.created_at, ApprovalRow.id)
        else:
            query = query.order_by(ApprovalRow.created_at.desc(), ApprovalRow.id.desc())
        with Session(self._engine) as db, db.begin():
            self._expire_old(db)
            return [Approval.model_validate(row) for row in db.scalars(query)]

    def decide(self, approval_id: str, status: ApprovalStatus) -> Approval:
        with Session(self._engine) as db, db.begin():
            now = self._expire_old(db)
            # One conditional update, so only one of two competing decisions can match.
            changed = db.scalars(
                update(ApprovalRow)
                .where(ApprovalRow.id == approval_id, _is_pending, ApprovalRow.expires_at > now)
                .values(status=status.value, decided_at=now, arguments=None)
                .returning(ApprovalRow.id)
            ).all()
            found = _find(db, approval_id)
        if found is None:
            raise NotFoundError
        if not changed:
            raise NotPendingError
        return found

    def withdraw(self, approval_id: str) -> Approval:
        """Close a pending approval that no call is waiting for. A decided one is kept."""
        with Session(self._engine) as db, db.begin():
            self._expire_old(db)
            db.execute(
                update(ApprovalRow)
                .where(ApprovalRow.id == approval_id, _is_pending)
                .values(status=ApprovalStatus.WITHDRAWN.value, arguments=None)
                .execution_options(synchronize_session=False)
            )
            found = _find(db, approval_id)
        if found is None:
            raise NotFoundError
        return found

    def expire_old(self) -> None:
        """Erase the arguments of overdue approvals, even if nobody asks for approvals."""
        with Session(self._engine) as db, db.begin():
            self._expire_old(db)

    def _expire_old(self, db: Session) -> datetime:
        """Expire overdue approvals and return the time that was used."""
        now = self._clock()
        db.execute(
            update(ApprovalRow)
            .where(_is_pending, ApprovalRow.expires_at <= now)
            .values(status=ApprovalStatus.EXPIRED.value, arguments=None)
            .execution_options(synchronize_session=False)
        )
        return now


_is_pending = ApprovalRow.status == ApprovalStatus.PENDING.value


def _find(db: Session, approval_id: str) -> Approval | None:
    row = db.get(ApprovalRow, approval_id)
    return None if row is None else Approval.model_validate(row)
