"""The audit log as a file with one JSON object per line. Several gateways can share it."""

import json
import os
import stat
import sys
import time
from pathlib import Path
from typing import Any

import anyio

from bufferstop.audit.chain import START, Checker, Link, LogChangedError, check_seal, seal
from bufferstop.tokens import ConfigError

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

LOCK_TIMEOUT = 5.0  # Seconds. The lock is held for less than a millisecond.
_LOCK_RETRY = 0.01
_CHUNK = 64 * 1024
# Windows does not let others read what is locked, so one byte far behind the entries is locked.
_LOCKED_BYTE = 1 << 62
_OPEN = os.O_RDWR | os.O_CREAT | os.O_APPEND | getattr(os, "O_BINARY", 0)


class LogFile:
    """Appends linked entries. Raises if the file is not as the last gateway left it."""

    def __init__(self, path: Path, key: bytes | None) -> None:
        self._key = key
        self._fd = os.open(path, _OPEN, 0o600)
        # A pipe or terminal cannot be read back, so there the chain starts with each gateway.
        self._regular = stat.S_ISREG(os.fstat(self._fd).st_mode)
        self._last = START
        self._own: tuple[int, bytes] | None = None  # Where our newest line is, and the line.
        try:
            if self._regular:
                _wait_for_lock(self._fd)
            try:
                self._find_last()
            finally:
                self._unlock()
        except LogChangedError as exc:
            self.close()
            raise ConfigError(
                f"{path}: {exc}. Move the file away to start a new log, and keep it to look into"
            ) from None
        except BaseException:
            self.close()
            raise

    async def append(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Return the entry as it was written."""
        deadline = anyio.current_time() + LOCK_TIMEOUT
        while not self._try_lock():
            if anyio.current_time() > deadline:
                raise TimeoutError("the audit log is locked")
            await anyio.sleep(_LOCK_RETRY)
        # Nothing is awaited while the lock is held, so that calls in this process take turns too.
        try:
            size = self._find_last()
            sealed = seal(entry, self._last, self._key)
            line = json.dumps(sealed).encode() + b"\n"
            self._write(line, size)
            self._last = Link(sealed["seq"], sealed["hash"])
            self._own = (size, line)
            return sealed
        finally:
            self._unlock()

    def close(self) -> None:
        os.close(self._fd)

    def _find_last(self) -> int:
        """Read the newest entry, which another gateway may have added. Return the file's size."""
        if not self._regular:
            return 0
        info = os.fstat(self._fd)
        if info.st_nlink == 0:
            raise LogChangedError("the file was deleted or replaced")
        if self._own is not None:
            start, line = self._own
            if self._read(start, len(line)) != line:
                raise LogChangedError("entries were removed or changed")
        if info.st_size == 0:
            self._last = START
            return 0
        entry = parse(self._last_line(info.st_size))
        link = None if entry is None else check_seal(entry, self._key)
        if link is None:
            raise LogChangedError(
                "the newest entry was changed, or written with another key or an older version"
            )
        self._last = link
        return info.st_size

    def _last_line(self, size: int) -> bytes:
        start, tail = size, b""
        while start > 0 and b"\n" not in tail[:-1]:
            length = min(_CHUNK, start)
            start -= length
            tail = self._read(start, length) + tail
        return tail[tail.rfind(b"\n", 0, -1) + 1 :]

    def _read(self, start: int, length: int) -> bytes:
        os.lseek(self._fd, start, os.SEEK_SET)
        parts = []
        while length > 0 and (part := os.read(self._fd, length)):
            parts.append(part)
            length -= len(part)
        return b"".join(parts)

    def _write(self, line: bytes, size: int) -> None:
        written = 0
        try:
            while written < len(line):
                written += os.write(self._fd, line[written:])
        except OSError:
            if self._regular and written:  # Such as a full disk. Leave no half entry behind.
                os.ftruncate(self._fd, size)
            raise

    def _try_lock(self) -> bool:
        return not self._regular or _try_lock(self._fd)

    def _unlock(self) -> None:
        if self._regular:
            _unlock(self._fd)


if sys.platform == "win32":

    def _try_lock(fd: int) -> bool:
        try:
            _lock_byte(fd, msvcrt.LK_NBLCK)
        except PermissionError:
            return False
        return True

    def _unlock(fd: int) -> None:
        _lock_byte(fd, msvcrt.LK_UNLCK)

    def _lock_byte(fd: int, mode: int) -> None:
        before = os.lseek(fd, 0, os.SEEK_CUR)
        os.lseek(fd, _LOCKED_BYTE, os.SEEK_SET)
        try:
            msvcrt.locking(fd, mode, 1)
        finally:
            os.lseek(fd, before, os.SEEK_SET)

else:

    def _try_lock(fd: int) -> bool:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return False
        return True

    def _unlock(fd: int) -> None:
        fcntl.flock(fd, fcntl.LOCK_UN)


def _wait_for_lock(fd: int) -> None:
    deadline = time.monotonic() + LOCK_TIMEOUT
    while not _try_lock(fd):
        if time.monotonic() > deadline:
            raise ConfigError("another program keeps the audit log locked")
        time.sleep(_LOCK_RETRY)


def parse(line: bytes) -> dict[str, Any] | None:
    """Read one line. None if it is not exactly what Bufferstop would have written."""
    try:
        entry = json.loads(line)
        # Otherwise a changed line could still have the right hash, such as one with a name twice.
        same = isinstance(entry, dict) and json.dumps(entry).encode() + b"\n" == line
    except (ValueError, RecursionError):
        return None
    return entry if same else None


def verify_file(path: Path, key: bytes | None, checkpoint: Link | None = None) -> str:
    """Return a report, or raise LogChangedError."""
    checker = Checker(key, () if checkpoint is None else (checkpoint,))
    try:
        with path.open("rb") as file:
            # A gateway may be writing. Without the lock, half a line could be read.
            _wait_for_lock(file.fileno())
            left = os.fstat(file.fileno()).st_size
            _unlock(file.fileno())
            while left > 0 and (line := file.readline(left)):
                left -= len(line)
                entry = parse(line)
                if entry is None:
                    raise LogChangedError(f"line {checker.last.seq + 1} is not a log entry")
                checker.add(entry)
    except OSError as exc:
        raise ConfigError(f"cannot read the audit log {path}: {exc.strerror}") from None
    return checker.finish()
