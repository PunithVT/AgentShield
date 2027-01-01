"""Runs a tool server where it can only see the files it was given.

Uses bubblewrap, so it needs Linux but no Docker, root access or background service.
"""

import os
import shutil
from collections.abc import Iterable, Iterator
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from bufferstop.tokens import ConfigError

# Programs and libraries. Nothing here is private on an ordinary system.
_SYSTEM = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64")
_SETTINGS = (
    "/etc/alternatives",
    "/etc/ca-certificates",
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/pki/tls/certs",
    "/etc/ssl/certs",
    "/etc/ssl/openssl.cnf",
)
_MAX_LINKS = 40  # As in the Linux kernel.
_NETWORK_SETTINGS = ("/etc/hosts", "/etc/nsswitch.conf", "/etc/resolv.conf")


@dataclass(frozen=True)
class Sandbox:
    read: tuple[Path, ...] = ()
    write: tuple[Path, ...] = ()
    network: bool = False

    def can_change(self, path: Path) -> bool:
        """Whether a program in the sandbox can change or replace the path."""
        return any(_contains(folder, path) for folder in self.write)

    def can_replace(self, path: Path) -> bool:
        """Like `can_change`, but not for a path that is shared as writable itself."""
        return any(_contains(folder, path, strictly=True) for folder in self.write)

    def find_linked(self, files: Iterable[str]) -> tuple[str, str] | None:
        """Find one the sandbox can change under a second name, a hard link. Return both names."""
        known = {}
        for file in files:
            with suppress(OSError):
                info = os.stat(file)
                if info.st_nlink > 1:
                    known[info.st_dev, info.st_ino] = file
        inodes = {inode for _, inode in known}
        folders = []
        for shared in self.write:
            with suppress(OSError):
                info = os.stat(shared)
                if (info.st_dev, info.st_ino) in known:
                    return known[info.st_dev, info.st_ino], str(shared)
                folders.append(os.path.realpath(shared))
        while known and folders:
            with suppress(OSError), os.scandir(folders.pop()) as entries:
                for entry in entries:
                    if entry.is_dir(follow_symlinks=False):
                        folders.append(entry.path)
                    elif entry.inode() in inodes:  # Cheaper than asking for every file.
                        info = entry.stat(follow_symlinks=False)
                        if (info.st_dev, info.st_ino) in known:
                            return known[info.st_dev, info.st_ino], entry.path
        return None

    def wrap(self, command: list[str]) -> list[str]:
        """Return the command that runs `command` in the sandbox, or raise ConfigError."""
        program = shutil.which("bwrap")
        if program is None:
            raise ConfigError(
                "the sandbox needs Linux with bubblewrap (the bwrap command) installed"
            )
        for folder in os.get_exec_path():
            # The server could leave its own "bwrap" there, which the next start would run.
            if self.can_change(Path(folder, "bwrap")):
                raise ConfigError(
                    f"{folder} is in PATH, so the sandbox cannot be allowed to write it"
                )
            if os.path.abspath(folder) == os.path.dirname(os.path.abspath(program)):
                break
        options = ["--unshare-all", "--die-with-parent", "--new-session"]
        if self.network:
            options.append("--share-net")
        for system in _SYSTEM:
            if os.path.islink(system):  # On most systems /bin points to usr/bin.
                options += ["--symlink", os.readlink(system), system]
            else:
                options += ["--ro-bind-try", system, system]
        for setting in _SETTINGS + (_NETWORK_SETTINGS if self.network else ()):
            options += ["--ro-bind-try", setting, setting]
        options += ["--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]  # noqa: S108
        for path in (*self.read, *self.write):
            if self.can_replace(path):
                # The server could replace it with a link to any other place, which the
                # next start would then share.
                raise ConfigError(f"{path} cannot be shared on its own: its folder is writable")
        # Parents come first, so the rule for the more specific path wins.
        binds = [(_checked(path), "--ro-bind") for path in self.read]
        binds += [(_checked(path), "--bind") for path in self.write]
        for shared, option in sorted(binds, key=lambda bind: (bind[0], bind[1] == "--bind")):
            options += [option, shared, shared]
        return [program, *options, "--chdir", "/", "--", *command]


def _contains(folder: Path, path: Path, strictly: bool = False) -> bool:
    """Whether the path is in the folder, or is reached through a link that is.

    Whoever can change such a link decides where the path leads.
    """
    for resolve in (os.path.abspath, os.path.realpath):
        parent, child = resolve(folder), resolve(path)
        if child.startswith(parent.rstrip("/") + "/") or (child == parent and not strictly):
            return True
    parent = os.path.realpath(folder)
    return any(
        place.startswith(parent.rstrip("/") + "/")
        # bwrap gets the path without "..", but the gateway opens it as written.
        for start in (os.path.abspath(path), os.path.join(os.getcwd(), path))
        for place in _places(start)
    )


def _places(path: str) -> Iterator[str]:
    """Every file, folder and link that is passed on the way to an absolute path."""
    current, links = "/", 0
    parts = path.split("/")[::-1]  # The next one is last.
    while parts:
        part = parts.pop()
        if part in ("", "."):
            continue
        if part == "..":
            current = os.path.dirname(current)
            continue
        place = os.path.join(current, part)
        yield place
        if not os.path.islink(place):
            current = place
            continue
        links += 1
        if links > _MAX_LINKS:
            raise ConfigError(f"{path} leads through too many links")
        target = os.readlink(place)
        if target.startswith("/"):
            current = "/"
        parts += target.split("/")[::-1]


def _checked(path: Path) -> str:
    absolute = os.path.abspath(path)
    if os.path.realpath(absolute) == "/":
        raise ConfigError("the whole disk cannot be shared with the sandbox; name a folder")
    if not os.path.exists(absolute):
        raise ConfigError(f"cannot share {path} with the sandbox: it does not exist")
    return absolute
