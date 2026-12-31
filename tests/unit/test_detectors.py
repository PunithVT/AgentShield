import time
from typing import Any

import pytest

from agentshield.detectors import find_in_value, redact_value
from agentshield.detectors.scan import PERSONAL_KINDS, SECRET_KINDS

ALL = SECRET_KINDS | PERSONAL_KINDS
X = "aB3" * 30  # Tokens are assembled here, so that scanners do not report this file.


@pytest.mark.parametrize(
    ("kind", "secret"),
    [
        ("aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("github_token", "ghp_" + X[:36]),
        ("github_token", "github_pat_" + X[:40]),
        ("gitlab_token", "glpat-" + X[:20]),
        ("slack_token", "xoxb-" + "1234567890-abc"),
        ("google_api_key", "AIza" + X[:35]),
        ("stripe_key", "sk_" + "live_" + X[:24]),
        ("ai_api_key", "sk-" + "ant-api03-" + X[:40]),
        ("npm_token", "npm_" + X[:36]),
        ("pypi_token", "pypi-" + X[:60]),
        ("hugging_face_token", "hf_" + X[:34]),
        ("sendgrid_key", "SG." + X[:22] + "." + X[:43]),
        ("jwt", "eyJ" + X[:20] + ".eyJ" + X[:20] + "." + X[:20]),
        ("payment_card", "4111 1111 1111 1111"),
        ("payment_card", "5555555555554444"),
        ("payment_card", "3782-822463-10005"),
        ("iban", "GB82 WEST 1234 5698 7654 32"),
        ("iban", "DE89370400440532013000"),
        ("us_ssn", "219-09-9999"),
        ("aadhaar", "2345 6789 0124"),
        ("india_pan", "ABCPE1234F"),
        ("email", "test.person@example.com"),
        ("phone", "+91 98765 43210"),
    ],
)
def test_finds_and_removes(kind: str, secret: str) -> None:
    text, found = redact_value(f"Before {secret} AFTER", {kind})
    assert found == {kind}
    assert text == f"Before [removed by AgentShield: {kind}] AFTER"


def test_private_key_is_removed_even_if_cut_off() -> None:
    whole = "a\n-----BEGIN RSA " + "PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----\nb"
    assert redact_value(whole, ALL)[0] == "a\n[removed by AgentShield: private_key]\nb"
    cut = "a\n-----BEGIN " + "PRIVATE KEY-----\nMIIabc\nMIIdef"
    assert redact_value(cut, ALL)[0] == "a\n[removed by AgentShield: private_key]"


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1112",
        "order 1234567890123456 at 1767225600000",
        "2345 6789 0125",
        "234567890124",
        "GB82 WEST 1234 5698 7654 33",
        "000-12-3456 and 2026-12-31",
        "password: required, token = none",
        "password: ${DB_PASSWORD_1}",
        "class sk-loading-spinner-container-large",
        "https://example.com:8080/a@b",
        "550e8400-e29b-41d4-a716-446655440000",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "",
    ],
)
def test_leaves_ordinary_text_alone(text: str) -> None:
    assert redact_value(text, ALL) == (text, frozenset())


@pytest.mark.parametrize(
    "text",
    ["AKIA\u200bIOSFODNN7EXAMPLE", "\uff21KIAIOSFODNN7EXAMPLE", "\u202eAKIAIOSFODNN7EXAMPLE"],
)
def test_sees_through_simple_disguises(text: str) -> None:
    redacted, found = redact_value(f"é {text} é", ALL)
    assert found == {"aws_access_key"}
    assert "EXAMPLE" not in redacted and redacted.startswith("é ") and redacted.endswith(" é")


def test_walks_json_values() -> None:
    value: Any = {
        "db_password": "hunter2hunter2",
        "note": "password = hunter2hunter2!",
        "url": "postgres://app:hunter2@db/main",
        "card": 4111111111111111,
        "list": [{"AKIAIOSFODNN7EXAMPLE": 1}],
        "other": [1, 1.5, True, None],
    }
    assert redact_value(value, ALL)[0] == {
        "db_password": "[removed by AgentShield: password]",
        "note": "password = [removed by AgentShield: password]",
        "url": "postgres://app:[removed by AgentShield: url_password]@db/main",
        "card": "[removed by AgentShield: payment_card]",
        "list": [{"[removed by AgentShield: aws_access_key]": 1}],
        "other": [1, 1.5, True, None],
    }


def test_only_looks_for_the_given_kinds() -> None:
    assert find_in_value("4111 1111 1111 1111 a@example.com", {"email"}) == {"email"}


@pytest.mark.parametrize(
    "piece",
    ["a", "1", "4 ", "4-", "-----BEGIN PRIVATE KEY-----", "eyJaaaaaaaaaaaa.", "password=", "a@",
     "ab://x:", "sk-a", "+1 (", "GB82 ", ".a", "é"],
)  # fmt: skip
def test_hostile_text_is_scanned_in_linear_time(piece: str) -> None:
    started = time.perf_counter()
    redact_value(piece * (200_000 // len(piece)), ALL)
    assert time.perf_counter() - started < 3
