from pathlib import Path

import pytest

from bufferstop.policy import PolicyError, load_policy

ROOT = Path(__file__).parents[2]


def test_default_policy_loads() -> None:
    assert "send_email" in load_policy(ROOT / "policies/default.yaml").tools


@pytest.mark.parametrize(
    "text",
    [
        "",
        "tools: {}",
        "version: 2\ntools: {}",
        "version: 1\ntools: {a: {action: alow}}",
        "version: 1\ntools: {a: {action: allow, label: [private]}}",
        "version: 1\ntools: {a: {action: allow, labels: [secret]}}",
        "version: 1\ntools: {a: {action: allow, arguments: {x: {pattern: '['}}}}",
        "version: 1\ntools: {a: {action: allow, arguments: {x: {}}}}",
        "version: 1\ntools: {a: {action: allow, arguments: {x: {pattern: }}}}",
        "version: 1\ntools: {a: {action: allow, arguments: {x: {any: false}}}}",
        "version: 1\ntools: {a: {action: allow, arguments: {x: {any: true, pattern: a}}}}",
        "version: 1\ndata_flow: {action: allow}\ntools: {}",
        "version: 1\ndetection: {secrets: {in_results: hide}}\ntools: {}",
        "version: 1\ndetection: {personal_data: {kinds: [name]}}\ntools: {}",
        "version: 1\ntools:\n  a: {action: deny}\n  a: {action: allow}",
        "version: 1\ntools: {? [a] : {action: allow}}",
        "version: 1\nresult_size: {text: 0}\ntools: {}",
        "version: 1\nresult_size: {text: 99000000}\ntools: {}",
        "version: 1\nresult_size: {txt: 5}\ntools: {}",
        "version: 1\ntools: {a: {action: allow, result_size: {text: '5'}}}",
        "version: 1\ntools: !!python/object/apply:os.getcwd []",
        "version: [",
    ],
)
def test_invalid_policies_are_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "policy.yaml"
    path.write_text(text)
    with pytest.raises(PolicyError):
        load_policy(path)


def test_missing_file_is_rejected(tmp_path: Path) -> None:
    with pytest.raises(PolicyError):
        load_policy(tmp_path / "missing.yaml")
