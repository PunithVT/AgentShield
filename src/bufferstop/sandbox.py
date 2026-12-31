"""Runs a tool server where it can only see the files it was given.

Uses bubblewrap, so it needs Linux but no Docker, root access or background service.
"""

import os
import shutil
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
_NETWORK_SETTINGS = ("/etc/hosts", "/etc/nsswitch.conf", "/etc/resolv.conf")


@dataclass(frozen=True)
class Sandbox:
    read: tuple[Path, ...] = ()
    write: tuple[Path, ...] = ()
    network: bool = False

    def can_change(self, path: Path) -> bool:
        """Whether a program in the sandbox can change or replace the path."""
        return any(_contains(folder, path) for folder in self.write)

    def wrap(self, command: list[str]) -> list[str]:
        """Return the command that runs `command` in the sandbox, or raise ConfigError."""
        program = shutil.which("bwrap")
        if program is None:
            raise ConfigError("--sandbox needs Linux with bubblewrap (the bwrap command) installed")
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
            if any(_contains(folder, path, strictly=True) for folder in self.write):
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
    """Compare both as written and with links followed, because either can be misleading."""
    for resolve in (os.path.abspath, os.path.realpath):
        parent, child = resolve(folder), resolve(path)
        if child.startswith(parent.rstrip("/") + "/") or (child == parent and not strictly):
            return True
    return False


def _checked(path: Path) -> str:
    absolute = os.path.abspath(path)
    if os.path.realpath(absolute) == "/":
        raise ConfigError("the whole disk cannot be shared with the sandbox; name a folder")
    if not os.path.exists(absolute):
        raise ConfigError(f"cannot share {path} with the sandbox: it does not exist")
    return absolute
