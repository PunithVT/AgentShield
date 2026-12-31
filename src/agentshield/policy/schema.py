"""The YAML policy format. Mistakes are rejected at startup, never ignored."""

import re
from collections.abc import Hashable
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from agentshield.models import Action, Label


class PolicyError(Exception):
    """The policy file is missing or invalid."""


class ArgumentRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    pattern: str

    @field_validator("pattern")
    @classmethod
    def _must_compile(cls, value: str) -> str:
        try:
            re.compile(value)
        except re.error as exc:
            raise ValueError(f"invalid regular expression: {exc}") from exc
        return value


class ToolRule(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Action
    labels: frozenset[Label] = frozenset()
    arguments: dict[str, ArgumentRule] = Field(default_factory=dict)


class DataFlowRule(BaseModel):
    """Applies when untrusted content, private data and an external tool meet."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    action: Literal[Action.DENY, Action.REQUIRE_APPROVAL] = Action.DENY


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: Literal[1]
    data_flow: DataFlowRule = Field(default_factory=DataFlowRule)
    tools: dict[str, ToolRule]


class _StrictLoader(yaml.SafeLoader):
    """PyYAML keeps the last duplicate key silently, which could hide a deny rule."""

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        seen = set()
        for key_node, _ in node.value:
            key = self.construct_object(key_node, deep=True)
            if key in seen:
                raise yaml.constructor.ConstructorError(
                    None, None, f"duplicate key {key!r}", key_node.start_mark
                )
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_policy(path: Path) -> Policy:
    try:
        # _StrictLoader extends SafeLoader, so it cannot build arbitrary objects.
        data = yaml.load(path.read_text(encoding="utf-8"), Loader=_StrictLoader)  # noqa: S506
        return Policy.model_validate(data)
    except (OSError, UnicodeError, TypeError, yaml.YAMLError, ValidationError) as exc:
        raise PolicyError(f"cannot load policy {path}: {exc}") from exc
