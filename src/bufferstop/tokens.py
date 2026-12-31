"""Reads the API tokens from the environment. Messages never contain the value."""

from collections.abc import Mapping

GATEWAY_TOKEN = "BUFFERSTOP_GATEWAY_TOKEN"  # noqa: S105 - a variable name, not a token
OPERATOR_TOKEN = "BUFFERSTOP_OPERATOR_TOKEN"  # noqa: S105
AGENT_TOKEN = "BUFFERSTOP_AGENT_TOKEN"  # noqa: S105
MIN_LENGTH = 32


class ConfigError(Exception):
    """A setting is missing or unsafe."""


def read_token(env: Mapping[str, str], name: str) -> str:
    token = env.get(name, "")
    if not token:
        raise ConfigError(f"{name} is not set")
    check_token(token, name)
    return token


def check_token(token: str, name: str) -> None:
    if len(token) < MIN_LENGTH:
        raise ConfigError(f"{name} must be at least {MIN_LENGTH} characters")
    if not all("!" <= char <= "~" for char in token):
        raise ConfigError(f"{name} must contain only ASCII characters and no spaces")
