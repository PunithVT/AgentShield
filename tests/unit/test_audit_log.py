"""The audit file: linked entries, several writers, and what a check of it finds."""

import asyncio
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

from bufferstop import main as gateway
from bufferstop.audit import JsonlAuditLog
from bufferstop.audit.chain import LogChangedError, parse_checkpoint
from bufferstop.audit.file import verify_file
from bufferstop.models import Action, Decision, Label, ToolCall
from bufferstop.tokens import ConfigError

KEY = b"audit-key-for-tests-0123456789abcdef"
ALLOWED = Decision(action=Action.ALLOW, rule="tool_allowed", reason="Allowed ✓.")


async def write(log: JsonlAuditLog, *tools: str) -> None:
    for tool in tools:
        await log.write(ToolCall(name=tool, arguments={"to": 1}), ALLOWED, frozenset(Label))


def fill(path: Path, *tools: str, key: bytes | None = KEY) -> None:
    log = JsonlAuditLog(path, "s", key=key)
    asyncio.run(write(log, *tools))
    log.close()


def lines(path: Path) -> list[bytes]:
    return path.read_bytes().splitlines(keepends=True)


@pytest.fixture(params=[KEY, None], ids=["key", "no-key"])
def key(request: pytest.FixtureRequest) -> bytes | None:
    return request.param


@pytest.fixture
def path(tmp_path: Path) -> Path:
    return tmp_path / "audit.jsonl"


def test_untouched_log_passes_across_restarts(path: Path, key: bytes | None) -> None:
    fill(path, "a", "b", key=key)
    fill(path, "x" * 200, "c", key=key)
    report = verify_file(path, key)
    assert "Entries checked: 4." in report
    assert ("Checked without" in report) == (key is None)
    checkpoint = parse_checkpoint(report.split()[-1])
    fill(path, "d", key=key)
    assert "Entries checked: 5." in verify_file(path, key, checkpoint)


CHANGES: dict[str, tuple[Callable[[list[bytes]], list[bytes]], str]] = {
    "edited": (lambda old: [old[0], old[1].replace(b'"b"', b'"z"'), *old[2:]], "entry 2 was"),
    "removed": (lambda old: [old[0], *old[2:]], "entry 2 is missing"),
    "first removed": (lambda old: old[1:], "entry 1 is missing"),
    "swapped": (lambda old: [old[1], old[0], *old[2:]], "entry 1 is missing"),
    "repeated": (lambda old: [old[0], *old], "entry 2 is missing"),
    "added": (lambda old: [old[0], b'{"tool": "z"}\n', *old[1:]], "entry 2 was changed"),
    "name twice": (lambda old: [old[0].replace(b"{", b'{"tool": "z", ', 1), *old[1:]], "line 1"),
    "respaced": (lambda old: [old[0].replace(b": ", b":"), *old[1:]], "line 1"),
    "blank line": (lambda old: [old[0], b"\n", *old[1:]], "line 2"),
    "cut short": (lambda old: [*old[:-1], old[-1][:-5]], "line 3"),
}


@pytest.mark.parametrize("name", CHANGES)
def test_changes_are_found(path: Path, key: bytes | None, name: str) -> None:
    fill(path, "a", "b", "c", key=key)
    change, message = CHANGES[name]
    path.write_bytes(b"".join(change(lines(path))))
    with pytest.raises(LogChangedError, match=message):
        verify_file(path, key)


def test_removing_the_newest_entries_needs_a_checkpoint(path: Path) -> None:
    fill(path, "a", "b", "c")
    checkpoint = parse_checkpoint(verify_file(path, KEY).split()[-1])
    path.write_bytes(b"".join(lines(path)[:2]))
    assert "Entries checked: 2." in verify_file(path, KEY)
    with pytest.raises(LogChangedError, match="ends at entry 2, but it had 3"):
        verify_file(path, KEY, checkpoint)
    fill(path, "other")
    with pytest.raises(LogChangedError, match="entry 3 is not the one"):
        verify_file(path, KEY, checkpoint)


def test_rewritten_log_passes_only_without_a_key(path: Path) -> None:
    fill(path, "forged", key=None)
    assert "could have replaced all of it" in verify_file(path, None)
    with pytest.raises(LogChangedError, match="is not the key"):
        verify_file(path, KEY)


def test_several_gateways_share_one_file(path: Path) -> None:
    async def go() -> None:
        logs = [JsonlAuditLog(path, f"s{number}", key=KEY) for number in range(3)]
        await asyncio.gather(*(write(log, "a", "b", "c") for log in logs for _ in range(5)))
        for log in logs:
            log.close()

    asyncio.run(go())
    assert "Entries checked: 45." in verify_file(path, KEY)
    assert {json.loads(line)["session"] for line in lines(path)} == {"s0", "s1", "s2"}


@pytest.mark.parametrize(
    "harm",
    [
        lambda path: path.unlink(),
        lambda path: path.write_bytes(b""),
        lambda path: path.write_bytes(b"".join(lines(path)[:-1])),
        lambda path: path.write_bytes(path.read_bytes().replace(b'"b"', b'"z"')),
        lambda path: os.replace(path.with_suffix(".copy"), path),
    ],
    ids=["deleted", "emptied", "shortened", "edited", "replaced"],
)
def test_running_gateway_notices_changes(path: Path, harm: Callable[[Path], object]) -> None:
    async def go() -> None:
        log = JsonlAuditLog(path, "s", key=KEY)
        await write(log, "a", "b")
        path.with_suffix(".copy").write_bytes(path.read_bytes())
        try:
            harm(path)
        except PermissionError:  # Windows protects an open file from being deleted or replaced.
            assert sys.platform == "win32"
            await write(log, "c")
            log.close()
            assert "Entries checked: 3." in verify_file(path, KEY)
            return
        with pytest.raises(LogChangedError):
            await write(log, "c")
        log.close()

    asyncio.run(go())


def test_a_moved_log_is_still_written(path: Path) -> None:
    async def go() -> None:
        log = JsonlAuditLog(path, "s", key=KEY)
        await write(log, "a")
        if sys.platform == "win32":  # It keeps an open file where it is.
            with pytest.raises(PermissionError):
                path.rename(moved)
        else:
            path.rename(moved)
        await write(log, "b")
        log.close()

    moved = path.with_suffix(".old")
    asyncio.run(go())
    assert "Entries checked: 2." in verify_file(moved if moved.exists() else path, KEY)


@pytest.mark.parametrize("content", [b'{"tool": "old"}\n', b"text", b"\n", b"[" * 100_000])
def test_gateway_does_not_add_to_a_log_it_cannot_continue(path: Path, content: bytes) -> None:
    path.write_bytes(content)
    with pytest.raises(ConfigError, match="Move the file away"):
        JsonlAuditLog(path, "s", key=KEY)
    assert path.read_bytes() == content


def test_another_key_cannot_continue_a_log(path: Path) -> None:
    fill(path, "a", key=None)
    with pytest.raises(ConfigError, match="another key"):
        JsonlAuditLog(path, "s", key=KEY)


def test_full_disk_leaves_no_half_entry(path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    async def go() -> None:
        log = JsonlAuditLog(path, "s", key=KEY)
        await write(log, "a")
        real, writes = os.write, []

        def full(fd: int, data: bytes) -> int:
            writes.append(data)
            if len(writes) > 1:
                raise OSError("disk full")
            return real(fd, data[:10])

        with monkeypatch.context() as patch:
            patch.setattr(os, "write", full)
            with pytest.raises(OSError, match="disk full"):
                await write(log, "b")
        await write(log, "c")
        log.close()

    asyncio.run(go())
    assert [json.loads(line)["tool"] for line in lines(path)] == ["a", "c"]
    assert "Entries checked: 2." in verify_file(path, KEY)


def test_log_can_go_to_something_that_is_not_a_file() -> None:
    fill(Path(os.devnull), "a", "b")


def test_command_checks_a_file(
    path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("BUFFERSTOP_AUDIT_KEY", KEY.decode())
    fill(path, "a", "b")
    assert gateway.main(["--verify-log", str(path)]) == 0
    checkpoint = capsys.readouterr().out.split()[-1]
    path.write_bytes(lines(path)[0])
    assert gateway.main(["--verify-log", str(path), "--checkpoint", checkpoint]) == 1
    assert "the log was changed: the log ends at entry 1" in capsys.readouterr().err
    assert gateway.main(["--verify-log", str(path), "--checkpoint", "2:abc"]) == 2
    assert gateway.main(["--verify-log", str(path.with_suffix(".none"))]) == 2
    monkeypatch.setenv("BUFFERSTOP_AUDIT_KEY", "short")
    assert gateway.main(["--verify-log", str(path)]) == 2
    with pytest.raises(SystemExit):
        gateway.main(["--policy", str(path), "--checkpoint", checkpoint, "--", "true"])
