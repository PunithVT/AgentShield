"""HTTP client the gateway uses to reach the AgentShield API."""

import asyncio
from ipaddress import ip_address
from typing import Any

import httpx2

from agentshield.tokens import GATEWAY_TOKEN, ConfigError, check_token

REQUEST_TIMEOUT = 10.0


class ApiError(Exception):
    """The API could not be reached or gave an unexpected answer."""


class ApiUnavailableError(ApiError):
    """The API gave no answer this time. A later attempt may work."""


class ApiClient:
    """Raises ApiError for anything but the expected status and a JSON object."""

    def __init__(
        self, url: str, token: str, transport: httpx2.AsyncBaseTransport | None = None
    ) -> None:
        check_token(token, GATEWAY_TOKEN)
        base_url, loopback = _check_url(url)
        self._http = httpx2.AsyncClient(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}"},
            timeout=REQUEST_TIMEOUT,
            follow_redirects=False,
            # A proxy set in the environment must not see loopback traffic.
            trust_env=not loopback,
            transport=transport,
        )

    async def post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return await self._request("POST", path, 201, body)

    async def get(self, path: str) -> dict[str, Any]:
        return await self._request("GET", path, 200)

    async def delete(self, path: str) -> dict[str, Any]:
        return await self._request("DELETE", path, 200)

    async def close(self) -> None:
        await self._http.aclose()

    async def _request(
        self, method: str, path: str, expected: int, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        try:
            # The client's own timeout restarts with every chunk, so also cap the total.
            async with asyncio.timeout(REQUEST_TIMEOUT):
                response = await self._http.request(method, path, json=body)
        except (httpx2.HTTPError, TimeoutError) as exc:
            name = type(exc).__name__
            raise ApiUnavailableError(f"AgentShield API request failed: {name}") from None
        if response.status_code >= 500:
            raise ApiUnavailableError(f"AgentShield API answered with {response.status_code}")
        if response.status_code != expected:
            raise ApiError(f"AgentShield API answered with status {response.status_code}")
        try:
            data = response.json()
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise ApiError("AgentShield API answered with malformed data")
        return data


def _check_url(url: str) -> tuple[httpx2.URL, bool]:
    """Return the URL and whether its host is this machine."""
    try:
        parsed = httpx2.URL(url)
    except httpx2.InvalidURL:
        raise ConfigError("the API URL is not valid") from None
    if parsed.scheme not in ("http", "https") or not parsed.host:
        raise ConfigError("the API URL must start with https:// or http://")
    if parsed.userinfo or parsed.query or parsed.fragment:
        raise ConfigError("the API URL must not contain credentials, a query or a fragment")
    loopback = _is_loopback(parsed.host)
    if parsed.scheme == "http" and not loopback:
        raise ConfigError("the API URL must use https:// unless the host is this machine")
    return parsed, loopback


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ip_address(host).is_loopback
    except ValueError:
        return False
