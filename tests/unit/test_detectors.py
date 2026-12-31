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
        ("payment_card", "30569309025904"),
        ("payment_card", "6759649826438453"),
        ("iban", "DE89370400440532013000"),
        ("iban", "de89-3704-0044-0532-0130-00"),
        ("iban", "UA213223130000026007233566001"),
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
    whole = (
        "a\n-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEabcdef12\n-----END RSA PRIVATE KEY-----\nb"
    )
    assert redact_value(whole, ALL)[0] == "a\n[removed by AgentShield: private_key]\nb"
    cut = "a\n-----BEGIN " + "PRIVATE KEY-----\nMIIEabcdef12\nMIIdef"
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
        "DB_PASSWORD=\nREDIS_HOST=redis01\n",
        "password:\n  minLength8: true",
        "password = models.CharField(max_length=128)",
        "z.object({ password: z.string().min(8) })",
        "client_secret = settings.OAUTH2_CLIENT_SECRET",
        "apiKey: process.env.S3_API_KEY",
        "private_key: ~/.ssh/id_ed25519",
        "secret: arn:aws:secretsmanager:us-east-1:123456789012:secret:db",
        "credentials: https://docs.example.com/v2/auth",
        '{"url":"http://localhost:3000","email":"admin@example.com"}',
        "http://localhost:3000,admin@example.com",
        "DATABASE_URL=postgres://app:${DB_PASSWORD_1}@db:5432/app",
        'f"postgres://{user}:{password}@{host}/db"',
        "postgresql://USER:PASSWORD@HOST:5432/db",
        'if "-----BEGIN ' + 'PRIVATE KEY-----" in text: raise ValueError',
        '{"password": "Must be at least 8 characters"}',
        "550e8400-e29b-41d4-a716-446655440000",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "",
    ],
)
def test_leaves_ordinary_text_alone(text: str) -> None:
    assert redact_value(text, ALL - {"email"}) == (text, frozenset())


@pytest.mark.parametrize(
    "text",
    ["AKIA\u200bIOSFODNN7EXAMPLE", "\uff21KIAIOSFODNN7EXAMPLE", "\u202eAKIAIOSFODNN7EXAMPLE"],
)
def test_sees_through_simple_disguises(text: str) -> None:
    redacted, found = redact_value(f"é {text} é", ALL)
    assert found == {"aws_access_key"}
    assert "EXAMPLE" not in redacted and redacted.startswith("é ") and redacted.endswith(" é")


@pytest.mark.parametrize(
    "template",
    [
        "SECRET_KEY='{}'",
        "JWT_SECRET_KEY={}",
        "aws_session_token={}",
        "clientSecret: {}",
        "'password' => '{}'",
        'password := "{}"',
        'const password: string = "{}"',
        "**Password:** {}",
        '{{\\"password\\": \\"{}\\"}}',
        "postgres://app:{}@db:5432/x",
    ],
)
@pytest.mark.parametrize("secret", ["Tr0ub4dor33", "p@ssw0rd99", "%Gx7kk29LmQ"])
def test_removes_the_whole_password(template: str, secret: str) -> None:
    text, found = redact_value(template.format(secret), SECRET_KINDS)
    assert len(found) == 1 and secret[-4:] not in text and secret[:4] not in text


@pytest.mark.parametrize("secret", ["Tr0ub4dor;33xyz", "Tr0ub,4dor'33xyz", "a1" * 400])
def test_removes_a_quoted_password_up_to_its_quote(secret: str) -> None:
    text = redact_value(f'password: "{secret}", port: 1', SECRET_KINDS)[0]
    assert text == 'password: "[removed by AgentShield: password]", port: 1'


@pytest.mark.parametrize("name", ["clientSecret", "SecretAccessKey", "dbPassword", "SECRET_KEY"])
def test_knows_field_names(name: str) -> None:
    assert find_in_value({name: "9f8a7d6c5b4a3f2e1d"}, SECRET_KINDS) == {"password"}


@pytest.mark.parametrize(
    "text",
    [
        "4111 1111 1111 1111 12/28 123",
        "2026 4111 1111 1111 1111",
        "378282246310005 1226",
        "2341 2341 2346 01/01/1990",
        "1 2341 2341 2346",
    ],
)
def test_finds_numbers_next_to_other_numbers(text: str) -> None:
    assert find_in_value(text, {"payment_card", "aadhaar"})


def test_removed_keys_do_not_replace_each_other() -> None:
    value = {"AKIAIOSFODNN7EXAMPLE": 1, "AKIAIOSFODNN7EXAMPLF": 2}
    assert list(redact_value(value, ALL)[0].values()) == [1, 2]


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
    ["a", "1", "4 ", "4-", "-----BEGIN PRIVATE KEY-----", "eyJaaaaaaaaaaaa.", "password=", "password='", "api_key: \\\"", "3111 111111 ", "a@",
     "ab://x:", "sk-a", "+1 (", "GB82 ", ".a", "é"],
)  # fmt: skip
def test_hostile_text_is_scanned_in_linear_time(piece: str) -> None:
    started = time.perf_counter()
    redact_value(piece * (200_000 // len(piece)), ALL)
    assert time.perf_counter() - started < 3
