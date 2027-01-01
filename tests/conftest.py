"""Shared fixtures: a migrated database, a clock that tests control, and the API."""

import os
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import Engine, insert, make_url

from bufferstop.api import Settings, create_app
from bufferstop.api.database import Base, NewestEventRow, StopRow, connect
from bufferstop.api.settings import DATABASE_URL

ROOT = Path(__file__).parents[1]
GATEWAY = "gateway-token-for-tests-0123456789"
OPERATOR = "operator-token-for-tests-0123456789"
POSTGRES_URL = os.environ.get("BUFFERSTOP_TEST_DATABASE_URL")


class Clock:
    def __init__(self) -> None:
        self.now = datetime(2026, 1, 1, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def migrate(url: str) -> None:
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv(DATABASE_URL, url)
        command.upgrade(Config(ROOT / "alembic.ini"), "head")


@pytest.fixture(params=["sqlite", "postgresql"] if POSTGRES_URL else ["sqlite"])
def database_url(request: pytest.FixtureRequest, tmp_path: Path) -> str:
    if request.param == "sqlite":
        url = f"sqlite:///{tmp_path / 'test.db'}"
        migrate(url)
        return url
    assert POSTGRES_URL is not None
    # These tests delete every row.
    assert "test" in (make_url(POSTGRES_URL).database or ""), "not a test database"
    migrate(POSTGRES_URL)
    engine = connect(POSTGRES_URL)
    with engine.begin() as connection:
        for table in Base.metadata.sorted_tables:
            connection.execute(table.delete())
        connection.execute(insert(StopRow).values(id=1, stopped=False, changed_at=None))
        connection.execute(insert(NewestEventRow).values(id=1, seq=0, hash=""))
    engine.dispose()
    return POSTGRES_URL


@pytest.fixture
def engine(database_url: str) -> Iterator[Engine]:
    engine = connect(database_url)
    yield engine
    engine.dispose()


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def settings(database_url: str) -> Settings:
    return Settings(GATEWAY, OPERATOR, database_url)


@pytest.fixture
def api(settings: Settings, clock: Clock, tmp_path: Path) -> Iterator[TestClient]:
    app = create_app(settings, clock, frontend=tmp_path / "missing")
    yield TestClient(app, raise_server_exceptions=False)
    app.state.engine.dispose()
