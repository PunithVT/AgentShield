"""API settings, read from environment variables."""

from collections.abc import Mapping
from dataclasses import dataclass, field

from bufferstop.audit.chain import read_key
from bufferstop.text import is_agent_name
from bufferstop.tokens import (
    GATEWAY_TOKEN,
    OPERATOR_TOKEN,
    ConfigError,
    check_token,
    read_token,
)

DATABASE_URL = "BUFFERSTOP_DATABASE_URL"
GATEWAY_TOKENS = "BUFFERSTOP_GATEWAY_TOKENS"  # noqa: S105 - a variable name
DRILL_EVERY = "BUFFERSTOP_DRILL_EVERY"
MIN_DRILL_EVERY = 5
MAX_DRILL_EVERY = 10_000
DEFAULT_DATABASE_URL = "sqlite:///bufferstop.db"


@dataclass(frozen=True)
class Settings:
    # All of these can hold secrets, so they are left out of the repr.
    gateway_token: str = field(repr=False)
    operator_token: str = field(repr=False)
    database_url: str = field(repr=False, default=DEFAULT_DATABASE_URL)
    # About one drill for every this many requests. Zero means no drills.
    drill_every: int = 0
    # Only someone with this key can change the audit log unnoticed.
    audit_key: bytes | None = field(repr=False, default=None)
    # Tokens that each belong to one named agent. With these, the shared token can be empty.
    agent_tokens: Mapping[str, str] = field(repr=False, default_factory=dict)

    def __post_init__(self) -> None:
        if self.gateway_token or not self.agent_tokens:
            check_token(self.gateway_token, GATEWAY_TOKEN)
        for token in self.agent_tokens.values():
            check_token(token, f"each token in {GATEWAY_TOKENS}")
        check_token(self.operator_token, OPERATOR_TOKEN)
        if self.gateway_token == self.operator_token:
            # The gateway could otherwise approve its own calls.
            raise ConfigError(f"{GATEWAY_TOKEN} and {OPERATOR_TOKEN} must be different")
        tokens = [self.gateway_token, self.operator_token, *self.agent_tokens.values()]
        if len(set(tokens)) != len(tokens):
            raise ConfigError(f"each token in {GATEWAY_TOKENS} must be used only once")

        if self.drill_every and not MIN_DRILL_EVERY <= self.drill_every <= MAX_DRILL_EVERY:
            raise ConfigError(
                f"{DRILL_EVERY} must be from {MIN_DRILL_EVERY} to {MAX_DRILL_EVERY}, or 0 for none"
            )

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Settings":
        agent_tokens = _read_agent_tokens(env)
        shared = env.get(GATEWAY_TOKEN, "") if agent_tokens else read_token(env, GATEWAY_TOKEN)
        return cls(
            gateway_token=shared,
            operator_token=read_token(env, OPERATOR_TOKEN),
            database_url=read_database_url(env),
            drill_every=_read_drill_every(env),
            audit_key=read_key(env),
            agent_tokens=agent_tokens,
        )


def _read_agent_tokens(env: Mapping[str, str]) -> dict[str, str]:
    """Parse `name=token,name=token`. Messages never contain a token."""
    tokens: dict[str, str] = {}
    for part in filter(None, (part.strip() for part in env.get(GATEWAY_TOKENS, "").split(","))):
        name, found, token = part.partition("=")
        if not found or not is_agent_name(name):
            raise ConfigError(
                f"{GATEWAY_TOKENS} must look like name=token,name=token, with names of up to 40 "
                "lower-case letters, digits and hyphens"
            )
        if name in tokens:
            raise ConfigError(f"{GATEWAY_TOKENS} has two tokens for {name}")
        tokens[name] = token
    return tokens


def _read_drill_every(env: Mapping[str, str]) -> int:
    value = env.get(DRILL_EVERY) or "0"
    if not (value.isascii() and value.isdigit()):
        raise ConfigError(f"{DRILL_EVERY} must be a whole number")
    return int(value)


def read_database_url(env: Mapping[str, str]) -> str:
    return env.get(DATABASE_URL) or DEFAULT_DATABASE_URL
