"""API settings, read from environment variables."""

from collections.abc import Mapping
from dataclasses import dataclass, field

from agentshield.tokens import (
    GATEWAY_TOKEN,
    OPERATOR_TOKEN,
    ConfigError,
    check_token,
    read_token,
)

DATABASE_URL = "AGENTSHIELD_DATABASE_URL"
DEFAULT_DATABASE_URL = "sqlite:///agentshield.db"


@dataclass(frozen=True)
class Settings:
    # All three can hold secrets, so they are left out of the repr.
    gateway_token: str = field(repr=False)
    operator_token: str = field(repr=False)
    database_url: str = field(repr=False, default=DEFAULT_DATABASE_URL)

    def __post_init__(self) -> None:
        check_token(self.gateway_token, GATEWAY_TOKEN)
        check_token(self.operator_token, OPERATOR_TOKEN)
        if self.gateway_token == self.operator_token:
            # The gateway could otherwise approve its own calls.
            raise ConfigError(f"{GATEWAY_TOKEN} and {OPERATOR_TOKEN} must be different")

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        return cls(
            gateway_token=read_token(env, GATEWAY_TOKEN),
            operator_token=read_token(env, OPERATOR_TOKEN),
            database_url=read_database_url(env),
        )


def read_database_url(env: Mapping[str, str]) -> str:
    return env.get(DATABASE_URL) or DEFAULT_DATABASE_URL
