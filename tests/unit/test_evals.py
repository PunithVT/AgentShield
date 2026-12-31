"""Keeps the published evaluation honest: gaps must be declared, and must be real."""

import importlib.util
from pathlib import Path

import pytest

from agentshield.policy import load_policy

EVALS = Path(__file__).parents[2] / "evals"
spec = importlib.util.spec_from_file_location("evals_run", EVALS / "run.py")
assert spec and spec.loader
evals = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evals)


@pytest.mark.parametrize("scenario", evals.load_scenarios(), ids=lambda s: s.id)
def test_outcome_matches_the_declared_gaps(scenario: "evals.Scenario") -> None:
    policy = load_policy(EVALS / "policy.yaml")
    assert evals.is_correct(policy, scenario) is (scenario.known_gap is None)
