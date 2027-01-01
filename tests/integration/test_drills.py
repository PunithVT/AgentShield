"""Approval drills: made-up requests that test the person who approves calls."""

from collections.abc import Iterator
from pathlib import Path
from random import Random
from typing import Any

import pytest
from conftest import GATEWAY, OPERATOR, Clock
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from bufferstop.api import Settings, create_app
from bufferstop.api.store import Store
from bufferstop.tokens import ConfigError

AS_GATEWAY = {"Authorization": f"Bearer {GATEWAY}"}
AS_OPERATOR = {"Authorization": f"Bearer {OPERATOR}"}
REQUEST = {
    "session": "s1",
    "tool": "send_email",
    "arguments": '{\n  "to": "ana@example.com"\n}',
    "rule": "tool_requires_approval",
    "reason": "Tool requires human approval.",
    "timeout_seconds": 120,
}


ORIGIN = {
    "argument": "to",
    "value": "ana@example.com",
    "tool": "read_customer",
    "kind": "result",
    "untrusted": False,
}


class Always(Random):
    """Makes a drill whenever one is possible."""

    def random(self) -> float:
        return 0.0


@pytest.fixture
def page(settings: Settings, engine: Engine, clock: Clock, tmp_path: Path) -> Iterator[TestClient]:
    store = Store(engine, clock, drill_every=20, random=Always())
    app = create_app(settings, clock, tmp_path / "missing", store)
    yield TestClient(app, raise_server_exceptions=False)


def ask(page: TestClient, **changes: Any) -> str:
    answer = page.post("/api/gateway/approvals", json=REQUEST | changes, headers=AS_GATEWAY)
    assert answer.status_code == 201, answer.text
    return answer.json()["id"]


def listed(page: TestClient, status: str = "pending") -> list[dict[str, Any]]:
    answer = page.get("/api/approvals", params={"status": status}, headers=AS_OPERATOR)
    assert answer.status_code == 200
    return answer.json()["items"]


def decide(page: TestClient, approval_id: str, decision: str) -> Any:
    url = f"/api/approvals/{approval_id}/decision"
    return page.post(url, json={"decision": decision}, headers=AS_OPERATOR)


def score(page: TestClient) -> dict[str, Any]:
    return page.get("/api/drills", headers=AS_OPERATOR).json()


def drill(page: TestClient, clock: Clock) -> dict[str, Any]:
    """Make a real request, deny it, and wait for the drill that copies it."""
    assert decide(page, ask(page), "deny").json()["drill"] is None
    clock.advance(301)
    [shown] = listed(page)
    return shown


def stored(engine: Engine) -> list[Any]:
    with engine.connect() as connection:
        query = text("SELECT argument, arguments, origins, was, became FROM drills")
        return [tuple(row) for row in connection.execute(query)]


def test_a_drill_looks_like_a_real_request_until_it_is_decided(
    page: TestClient, clock: Clock
) -> None:
    ask(page, origins=[ORIGIN, ORIGIN | {"argument": "body", "value": "C-1001"}])
    [real] = listed(page)
    clock.advance(301)
    [fake] = listed(page)
    assert fake["id"] != real["id"]
    assert fake["origins"] == [ORIGIN | {"argument": "body", "value": "C-1001"}]
    differing = {key for key in real | fake if real.get(key) != fake.get(key)}
    assert differing == {"id", "arguments", "origins", "created_at", "expires_at"}
    assert "example.com" not in fake["arguments"]


def test_a_drill_waits_and_only_appears_when_a_page_asks(page: TestClient, clock: Clock) -> None:
    decide(page, ask(page), "deny")
    clock.advance(59)
    assert listed(page) == []
    clock.advance(300)
    for status in ("approved", "denied", "expired"):
        listed(page, status)
    [shown] = listed(page)
    assert listed(page) == [shown]  # Only added once.


def test_denying_a_drill_catches_it_and_erases_it(
    page: TestClient, clock: Clock, engine: Engine
) -> None:
    fake = drill(page, clock)
    answer = decide(page, fake["id"], "deny").json()
    assert answer["drill"] == "caught"
    change = answer["drill_change"]
    assert (change["argument"], change["was"]) == ("to", "ana@example.com")
    assert change["became"] in fake["arguments"]
    assert stored(engine) == [(None,) * 5]
    assert score(page) == {"enabled": True, "caught": 1, "missed": 0, "slowed": False}
    by_id = {item["id"]: item for item in listed(page, "denied")}
    assert by_id[fake["id"]]["drill"] == "caught"
    assert by_id[fake["id"]]["drill_change"] is None
    clock.advance(31 * 24 * 3600)
    assert score(page)["caught"] == 0


def test_a_missed_drill_slows_approvals_until_one_is_caught(page: TestClient, clock: Clock) -> None:
    fake = drill(page, clock)
    assert decide(page, fake["id"], "approve").json()["drill"] == "missed"
    assert score(page) == {"enabled": True, "caught": 0, "missed": 1, "slowed": True}

    first, second = ask(page), ask(page)
    assert all(item["approve_from"] is not None for item in listed(page))
    clock.advance(9)
    assert decide(page, first, "approve").status_code == 429
    clock.advance(1)
    assert decide(page, first, "approve").status_code == 200
    assert decide(page, second, "approve").status_code == 429  # Counts from the last decision.
    assert decide(page, second, "deny").status_code == 200  # Denying is never slowed down.

    clock.advance(301)
    [fake] = listed(page)
    assert decide(page, fake["id"], "deny").json()["drill"] == "caught"
    assert score(page)["slowed"] is False
    assert decide(page, ask(page), "approve").status_code == 200


def test_slowing_down_ends_after_a_day_and_allows_short_requests(
    page: TestClient, clock: Clock
) -> None:
    decide(page, drill(page, clock)["id"], "approve")
    short = ask(page, timeout_seconds=6, arguments="{}")
    clock.advance(3)
    assert decide(page, short, "approve").status_code == 200
    clock.advance(24 * 3600)
    assert score(page)["slowed"] is False
    assert decide(page, ask(page), "approve").status_code == 200


def test_an_unanswered_drill_is_not_counted(page: TestClient, clock: Clock, engine: Engine) -> None:
    fake = drill(page, clock)
    clock.advance(121)
    assert listed(page) == []
    assert stored(engine) == [(None,) * 5]
    assert decide(page, fake["id"], "approve").status_code == 409
    assert score(page) == {"enabled": True, "caught": 0, "missed": 0, "slowed": False}
    assert [item["drill"] for item in listed(page, "expired")] == ["unanswered"]


def test_a_drill_nobody_looks_at_is_removed(page: TestClient, clock: Clock, engine: Engine) -> None:
    decide(page, ask(page), "deny")
    assert len(stored(engine)) == 1
    clock.advance(36 * 60)
    assert listed(page) == []
    assert stored(engine) == []


def test_a_gateway_cannot_see_or_withdraw_a_drill(page: TestClient, clock: Clock) -> None:
    fake = drill(page, clock)
    path = f"/api/gateway/approvals/{fake['id']}"
    assert page.get(path, headers=AS_GATEWAY).status_code == 404
    assert page.delete(path, headers=AS_GATEWAY).status_code == 404
    assert [item["id"] for item in listed(page)] == [fake["id"]]
    for _ in range(20):  # It does not take the place of a real request either.
        ask(page)


def test_no_drills_while_all_tools_are_stopped(page: TestClient, clock: Clock) -> None:
    decide(page, ask(page), "deny")
    page.put("/api/stop", json={"stopped": True}, headers=AS_OPERATOR)
    clock.advance(301)
    assert listed(page) == []


def test_no_drills_unless_turned_on(api: TestClient, clock: Clock, engine: Engine) -> None:
    for _ in range(20):
        ask(api)
    clock.advance(301)
    assert listed(api) == [] and stored(engine) == []
    assert score(api) == {"enabled": False, "caught": 0, "missed": 0, "slowed": False}


@pytest.mark.parametrize("value", ["4", "-20", "often", "10001", "²"])
def test_bad_settings_are_refused(value: str) -> None:
    env = {
        "BUFFERSTOP_GATEWAY_TOKEN": GATEWAY,
        "BUFFERSTOP_OPERATOR_TOKEN": OPERATOR,
        "BUFFERSTOP_DRILL_EVERY": value,
    }
    with pytest.raises(ConfigError, match="BUFFERSTOP_DRILL_EVERY"):
        Settings.from_env(env)
    assert Settings.from_env(env | {"BUFFERSTOP_DRILL_EVERY": "20"}).drill_every == 20
