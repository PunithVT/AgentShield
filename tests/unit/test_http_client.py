import asyncio
import gzip

import httpx2
import pytest

from bufferstop import http_client
from bufferstop.http_client import LimitedClient


def fetch(body: bytes, **headers: str) -> httpx2.Response:
    async def go() -> httpx2.Response:
        named = {name.replace("_", "-"): value for name, value in headers.items()}
        answer = httpx2.Response(200, headers=named, stream=httpx2.ByteStream(body))
        transport = httpx2.MockTransport(lambda _: answer)
        async with LimitedClient(transport=transport) as client:
            async with client.stream("POST", "https://tools.example/mcp") as response:
                await response.aread()
                return response

    return asyncio.run(go())


def test_answers_are_limited_after_unpacking(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_client, "MAX_MESSAGE", 1000)
    assert fetch(b"x" * 1000).content == b"x" * 1000
    packed = fetch(gzip.compress(b"y" * 900), content_encoding="gzip", mcp_session_id="1")
    assert packed.content == b"y" * 900 and packed.headers["mcp-session-id"] == "1"
    for body, headers in (
        (b"x" * 1001, {}),
        (gzip.compress(b"x" * 1001), {"content_encoding": "gzip"}),
    ):
        with pytest.raises(httpx2.ReadError):
            fetch(body, **headers)


def test_event_streams_are_left_to_their_reader(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(http_client, "MAX_MESSAGE", 1000)
    assert len(fetch(b"x" * 5000, content_type="text/event-stream").content) == 5000
