from pathlib import Path

import pytest

from bufferstop import main as gateway
from bufferstop.api import Settings
from bufferstop.api import main as server
from bufferstop.api_client import ApiClient
from bufferstop.tokens import ConfigError

A, B = "a-hidden-value-" * 3, "b-hidden-value-" * 3


@pytest.mark.parametrize(
    ("first", "second"),
    [("", B), (A, ""), ("a-hidden-value", B), (A, A), (A + " x", B), (A + "é", B), (A + "\n", B)],
)
def test_api_refuses_to_start_with_bad_tokens(
    first: str,
    second: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("BUFFERSTOP_GATEWAY_TOKEN", first)
    monkeypatch.setenv("BUFFERSTOP_OPERATOR_TOKEN", second)
    assert server.main([]) == 2
    error = capsys.readouterr().err
    assert error.startswith("bufferstop-api: BUFFERSTOP_")
    assert "hidden-value" not in error


def test_api_refuses_to_start_without_tables(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUFFERSTOP_DATABASE_URL", raising=False)
    monkeypatch.setenv("BUFFERSTOP_GATEWAY_TOKEN", A)
    monkeypatch.setenv("BUFFERSTOP_OPERATOR_TOKEN", B)
    assert server.main([]) == 2
    assert "--migrate" in capsys.readouterr().err


def test_api_can_create_its_tables(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("BUFFERSTOP_DATABASE_URL", raising=False)
    monkeypatch.setenv("BUFFERSTOP_GATEWAY_TOKEN", A)
    monkeypatch.setenv("BUFFERSTOP_OPERATOR_TOKEN", B)
    started = []
    monkeypatch.setattr(server.uvicorn, "run", lambda app, **_: started.append(app))
    assert server.main(["--migrate"]) == 0
    assert server.main(["--migrate"]) == 0  # Nothing left to do.
    assert server.main([]) == 0
    assert len(started) == 3


def test_settings_do_not_show_secrets() -> None:
    settings = Settings(A, B, "postgresql://user:hunter2@host/db")
    assert "hidden-value" not in repr(settings) and "hunter2" not in repr(settings)


@pytest.mark.parametrize(
    "url",
    ["https://shield.example.com", "http://127.0.0.1:8000", "http://[::1]:1", "http://localhost"],
)
def test_safe_api_urls_are_accepted(url: str) -> None:
    ApiClient(url, A)


@pytest.mark.parametrize(
    "url",
    ["", "127.0.0.1:8000", "ftp://127.0.0.1", "http://shield.example.com", "http://10.0.0.1",
     "http://localhost.example.com", "http://127.0.0.1.example.com", "http://0.0.0.0",
     "http://127.0.0.1@example.com", "https://user:pw@example.com", "https://example.com/?a=b",
     "http://127.0.0.1:notaport"],
)  # fmt: skip
def test_unsafe_api_urls_are_refused(url: str) -> None:
    with pytest.raises(ConfigError):
        ApiClient(url, A)


@pytest.mark.parametrize(
    "options",
    [
        ["--approval-timeout", "4"],
        ["--approval-timeout", "3601"],
        ["--approval-timeout", "soon"],
        ["--servers", "servers.yaml"],
        ["--api-url", "http://127.0.0.1:1", "--audit-log", "x.jsonl"],
    ],
)
def test_gateway_refuses_bad_options(options: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BUFFERSTOP_GATEWAY_TOKEN", A)
    with pytest.raises(SystemExit):
        gateway.main(["--policy", "policies/default.yaml", *options, "--", "true"])


def test_tool_server_never_gets_the_gateways_own_settings(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BUFFERSTOP_GATEWAY_TOKEN", A)
    options = ["--env", "BUFFERSTOP_GATEWAY_TOKEN", "--", "true"]
    assert gateway.main(["--policy", "policies/default.yaml", *options]) == 2
    assert "cannot be passed" in capsys.readouterr().err


def test_api_refuses_a_bad_port() -> None:
    with pytest.raises(SystemExit) as caught:
        server.main(["--port", "99999"])
    assert caught.value.code == 2


def test_gateway_needs_a_token_for_the_api(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("BUFFERSTOP_GATEWAY_TOKEN", raising=False)
    policy = str(Path(__file__).parents[2] / "policies/default.yaml")
    assert gateway.main(["--policy", policy, "--api-url", "http://127.0.0.1:1", "--", "true"]) == 2
    assert "BUFFERSTOP_GATEWAY_TOKEN is not set" in capsys.readouterr().err
