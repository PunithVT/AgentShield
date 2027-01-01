"""HTTP client for tool servers that limits how much one answer may hold."""

from typing import Any

import httpx2

MAX_MESSAGE = 32 * 1024 * 1024  # Bytes, after unpacking. Well above what a policy can allow.


class LimitedClient(httpx2.AsyncClient):
    """Stops reading an answer that is too large, before it can use up the memory.

    An event stream can rightly stay open for long, so its events have to be limited one by
    one, by whoever reads them.
    """

    async def send(self, request: httpx2.Request, **options: Any) -> httpx2.Response:
        options["stream"] = True
        response = await super().send(request, **options)
        if response.headers.get("content-type", "").startswith("text/event-stream"):
            return response
        try:
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body += chunk
                if len(body) > MAX_MESSAGE:
                    raise httpx2.ReadError("The answer is too large.", request=request)
        finally:
            await response.aclose()
        # The body is unpacked by now, so these no longer describe it.
        headers = [
            (name, value)
            for name, value in response.headers.multi_items()
            if name.lower() not in ("content-encoding", "content-length", "transfer-encoding")
        ]
        return httpx2.Response(
            response.status_code, headers=headers, content=bytes(body), request=request
        )
