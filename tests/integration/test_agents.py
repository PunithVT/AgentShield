"""Which agent made a call: in the log, on the page and in what is sent to monitoring."""

import json
from pathlib import Path
from typing import Any

import pytest
from conftest import GATEWAY, OPERATOR, Clock
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from test_api import APPROVAL, EVENT
from test_drills import Always
from test_proxy import with_gateway

from bufferstop import main as gateway
from bufferstop.api import Settings, create_app
from bufferstop.api.store import Store
from bufferstop.audit.chain import LogChangedError
from bufferstop.audit.export import to_otlp
from bufferstop.audit.file import verify_file
from bufferstop.tokens import ConfigError

RESEARCH, BILLING = "research-token-0123456789-0123456789", "billing-token-0123456789-0123456789"
ENV = {
    "BUFFERSTOP_OPERATOR_TOKEN": OPERATOR,
    "BUFFERSTOP_GATEWAY_TOKENS": f"research={RESEARCH}, billing={BILLING}",
}


def send(api: TestClient, token: str, path: str, body: dict[str, Any]) -> int:
    headers = {"Authorization": f"Bearer {token}"}
    return api.post(f"/api/gateway/{path}", json=body, headers=headers).status_code


def items(api: TestClient, path: str, **params: str) -> list[dict[str, Any]]:
    headers = {"Authorization": f"Bearer {OPERATOR}"}
    answer = api.get(f"/api/{path}", params=params, headers=headers)
    assert answer.status_code == 200
    found: list[dict[str, Any]] = answer.json()["items"]
    return found


@pytest.fixture
def store(engine: Engine, clock: Clock) -> Store:
    return Store(engine, clock, drill_every=20, random=Always())


def start(store: Store, clock: Clock, tmp_path: Path, shared: str) -> TestClient:
    settings = Settings.from_env(ENV | {"BUFFERSTOP_GATEWAY_TOKEN": shared})
    return TestClient(create_app(settings, clock, tmp_path / "missing", store))


def test_an_agents_own_token_decides_its_name(store: Store, clock: Clock, tmp_path: Path) -> None:
    api = start(store, clock, tmp_path, GATEWAY)
    assert send(api, RESEARCH, "events", EVENT) == 201
    assert send(api, RESEARCH, "events", EVENT | {"agent": "billing"}) == 201
    assert send(api, GATEWAY, "events", EVENT | {"agent": "other"}) == 201
    assert send(api, GATEWAY, "events", EVENT) == 201
    for path, body in (("events", EVENT), ("approvals", APPROVAL)):
        assert send(api, GATEWAY, path, body | {"agent": "billing"}) == 403
    assert [event["agent"] for event in items(api, "events")] == [
        None,
        "other",
        "research",
        "research",
    ]
    assert [event["agent"] for event in items(api, "events", agent="other")] == ["other"]
    assert send(api, OPERATOR, "events", EVENT) == 401


def test_without_a_shared_token_an_empty_one_does_not_work(
    store: Store, clock: Clock, tmp_path: Path
) -> None:
    api = start(store, clock, tmp_path, "")
    assert send(api, BILLING, "events", EVENT) == 201
    for token in ("", GATEWAY):
        assert send(api, token, "events", EVENT) == 401


def test_a_drill_names_the_same_agent(store: Store, clock: Clock, tmp_path: Path) -> None:
    api = start(store, clock, tmp_path, "")
    request = APPROVAL | {"arguments": '{"to": "ana@example.com"}'}
    assert send(api, RESEARCH, "approvals", request) == 201
    clock.advance(301)
    shown = items(api, "approvals", status="pending")
    assert [item["agent"] for item in shown] == ["research"]  # Only the drill is still open.


def test_the_name_is_covered_by_the_log_check(
    store: Store, engine: Engine, clock: Clock, tmp_path: Path
) -> None:
    api = start(store, clock, tmp_path, "")
    assert send(api, RESEARCH, "events", EVENT) == 201
    assert "Entries checked: 1." in store.verify_log()
    for name in ("'billing'", "NULL"):
        with engine.begin() as connection:
            connection.execute(text(f"UPDATE events SET agent = {name}"))  # noqa: S608
        with pytest.raises(LogChangedError):
            store.verify_log()


@pytest.mark.parametrize(
    "value",
    [
        "hidden",
        f"Research={RESEARCH}",
        f"a b={RESEARCH}",
        "a=hidden",
        f"a={RESEARCH},a={BILLING}",
        f"a={RESEARCH},b={RESEARCH}",
        f"a={OPERATOR}",
    ],
)
def test_bad_agent_tokens_are_refused_without_repeating_them(value: str) -> None:
    with pytest.raises(ConfigError) as caught:
        Settings.from_env(ENV | {"BUFFERSTOP_GATEWAY_TOKENS": value})
    message = str(caught.value)
    assert not any(secret in message for secret in ("hidden", RESEARCH, OPERATOR))


def test_gateway_writes_the_name_to_its_log(tmp_path: Path) -> None:
    audit = tmp_path / "audit.jsonl"

    async def scenario(agent: Any) -> None:
        await agent.call_tool("read_document", {"name": "notes"})

    with_gateway(audit, scenario, options=("--agent", "research"))
    entry = json.loads(audit.read_text())
    assert entry["agent"] == "research"
    assert "Entries checked: 1." in verify_file(audit, None)
    sent = to_otlp([entry])["resourceLogs"][0]["scopeLogs"][0]["logRecords"][0]["attributes"]
    assert {"key": "gen_ai.agent.name", "value": {"stringValue": "research"}} in sent


@pytest.mark.parametrize("name", ["", "Research", "a b", "-a", "a" * 41, "аgent", "a\n"])
def test_gateway_refuses_names_that_could_mislead(name: str) -> None:
    with pytest.raises(SystemExit):
        gateway.main(["--policy", "p", f"--agent={name}", "--", "true"])
