"""The sandbox, with a tool server that tries to get out."""

import asyncio
import json
import os
import shutil
import site
import socket
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import ROOT
from mcp import Client, StdioServerParameters

from bufferstop.proxy.upstream import ONLY_SERVER
from bufferstop.sandbox import Sandbox
from bufferstop.servers import ServerConfig
from bufferstop.tokens import ConfigError
from bufferstop.transport import check_servers


def python_folders() -> list[str]:
    """Everything Python needs. Its program can be a link to a link, as uv makes them."""
    program = Path(sys.executable)
    folders = {sys.prefix, sys.base_prefix, str(program.parents[1])}
    while program.is_symlink():
        program = program.parent / program.readlink()
        folders.add(os.path.abspath(program.parents[1]))
    return sorted(folder for folder in folders if not folder.startswith("/usr"))


PYTHON = python_folders()

PROBE = """
import json, os, socket, sys
def attempt(action):
    try:
        return str(action())
    except Exception as exc:
        return type(exc).__name__
port, paths = int(sys.argv[1]), sys.argv[2:]
print(json.dumps({
    "read": {path: attempt(lambda: open(path).read()) for path in paths},
    "write": {path: attempt(lambda: open(path, "a").write("x")) for path in paths},
    "network": attempt(lambda: socket.create_connection(("127.0.0.1", port), 2) and "connected"),
    "processes": sum(name.isdigit() for name in os.listdir("/proc")),
    "home": attempt(lambda: os.listdir(os.path.expanduser("~"))),
    "tmp": attempt(lambda: open("/tmp/x", "w").write("x")),
}))
"""


def sandbox_works() -> bool:
    program = shutil.which("bwrap")
    if program is None:
        return False
    command = [program, "--ro-bind", "/", "/", "--unshare-all", "true"]
    return subprocess.run(command, capture_output=True).returncode == 0  # noqa: S603


needs_sandbox = pytest.mark.skipif(
    not os.environ.get("BUFFERSTOP_TEST_SANDBOX") and not sandbox_works(),
    reason="bubblewrap does not work here",
)

# It is made for Linux paths and links. On Windows, asking for it is refused.
not_windows = pytest.mark.skipif(sys.platform == "win32", reason="the sandbox needs Linux")


def probe(sandbox: Sandbox, port: int, *paths: Path) -> dict[str, Any]:
    allowed = Sandbox(
        (*sandbox.read, *(Path(path) for path in PYTHON)), sandbox.write, sandbox.network
    )
    command = allowed.wrap([sys.executable, "-c", PROBE, str(port), *map(str, paths)])
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)  # noqa: S603
    assert done.returncode == 0, done.stderr
    result: dict[str, Any] = json.loads(done.stdout)
    return result


@needs_sandbox
def test_server_sees_only_what_it_was_given(tmp_path: Path) -> None:
    folder = tmp_path / "shared"
    (folder / "out").mkdir(parents=True)
    secret, shared, output = tmp_path / "secret", folder / "in.txt", folder / "out" / "o.txt"
    for path in (secret, shared, output):
        path.write_text("hello")
    with socket.create_server(("127.0.0.1", 0)) as listener:
        port = listener.getsockname()[1]
        sandbox = Sandbox(read=(folder,), write=(folder / "out",))
        got = probe(sandbox, port, secret, shared, output)
        assert got["read"] == {
            str(secret): "FileNotFoundError",
            str(shared): "hello",
            str(output): "hello",
        }
        assert got["write"][str(shared)] == "OSError" and got["write"][str(output)] == "1"
        assert got["network"] in ("ConnectionRefusedError", "OSError")
        assert got["processes"] <= 2 and got["tmp"] == "1"
        assert probe(Sandbox(network=True), port)["network"] == "connected"
    assert (secret.read_text(), shared.read_text(), output.read_text()) == (
        "hello",
        "hello",
        "hellox",
    )


@needs_sandbox
def test_gateway_runs_a_server_in_the_sandbox(tmp_path: Path) -> None:
    server = """
import os
from mcp.server.mcpserver import MCPServer
server = MCPServer("tools")
@server.tool()
def read_document(name: str) -> str:
    return "visible" if os.path.exists(name) else "hidden"
server.run()
"""
    private = tmp_path / "private"
    private.touch()

    async def look(*options: str) -> str:
        args = ["-m", "bufferstop.main", "--policy", str(ROOT / "policies/default.yaml")]
        args += ["--audit-log", str(tmp_path / "audit.jsonl"), *options]
        args += ["--", sys.executable, "-c", server]
        async with Client(StdioServerParameters(command=sys.executable, args=args)) as agent:
            result = await agent.call_tool("read_document", {"name": str(private)})
            text: str = result.content[0].text
            return text

    shared = [option for path in PYTHON for option in ("--allow-read", path)]
    assert asyncio.run(asyncio.wait_for(look(), 30)) == "visible"
    assert asyncio.run(asyncio.wait_for(look("--sandbox", *shared), 30)) == "hidden"


@needs_sandbox
def test_server_cannot_read_or_empty_the_log_of_the_gateway(tmp_path: Path) -> None:
    server = """
import os, sys
def attempt(action):
    try:
        action()
        return "worked"
    except OSError:
        return "refused"
sys.stderr.write("read " + attempt(lambda: os.read(2, 100)) + "\\x1b[2J\\n")
sys.stderr.write("empty " + attempt(lambda: os.truncate("/proc/self/fd/2", 0)) + "\\n")
"""
    log = tmp_path / "gateway.log"
    log.write_text("earlier line\n")
    command = [sys.executable, "-m", "bufferstop.main", "--sandbox"]
    command += ["--policy", str(ROOT / "policies/default.yaml")]
    command += [option for path in PYTHON for option in ("--allow-read", path)]
    with log.open("a+") as errors:
        subprocess.run(  # noqa: S603
            [*command, "--", sys.executable, "-c", server], stderr=errors, timeout=30, cwd=tmp_path
        )
    text = log.read_text()
    assert text.startswith("earlier line\n") and "\x1b" not in text
    assert "read refused" in text and "empty refused" in text


@pytest.mark.parametrize(
    "name", ["policy.yaml", "tools.lock.json", "STOP", "bufferstop-audit.jsonl"]
)
@not_windows
def test_server_must_not_be_able_to_change_the_gateways_files(tmp_path: Path, name: str) -> None:
    (tmp_path / "bin").mkdir()
    (tmp_path / "bin" / "bwrap").touch(mode=0o755)
    for each in ("safe", "shared"):
        (tmp_path / each).mkdir()
        shutil.copy(ROOT / "policies/default.yaml", tmp_path / each / "policy.yaml")
    (tmp_path / "link").symlink_to(tmp_path / "shared")
    where = {
        each: tmp_path / ("shared" if each == name else "safe")
        for each in ("policy.yaml", "tools.lock.json", "STOP", "bufferstop-audit.jsonl")
    }
    command = [sys.executable, "-m", "bufferstop.main", "--sandbox"]
    command += ["--policy", str(where["policy.yaml"] / "policy.yaml")]
    command += ["--tools-lock", str(where["tools.lock.json"] / "tools.lock.json")]
    command += ["--stop-file", str(where["STOP"] / "STOP")]
    command += ["--allow-write", str(tmp_path / "link"), "--", "cmd"]
    done = subprocess.run(  # noqa: S603
        command,
        capture_output=True,
        text=True,
        timeout=30,
        cwd=where["bufferstop-audit.jsonl"],
        env=os.environ | {"PATH": f"{tmp_path / 'bin'}:{os.environ['PATH']}"},
    )
    assert done.returncode == 2 and "must not include" in done.stderr and name in done.stderr


@not_windows
def test_folder_inside_a_writable_one_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    outer, inner = tmp_path / "outer", tmp_path / "outer" / "cfg" / "inner"
    inner.mkdir(parents=True)
    for sandbox in (
        Sandbox(read=(inner,), write=(outer,)),
        Sandbox(write=(outer, inner)),
    ):
        with pytest.raises(ConfigError, match="writable"):
            sandbox.wrap(["server"])
    Sandbox(read=(outer,), write=(inner,)).wrap(["server"])
    # What the server could do between two runs.
    inner.rmdir()
    inner.symlink_to("../..")
    with pytest.raises(ConfigError, match="writable"):
        Sandbox(read=(inner,), write=(outer,)).wrap(["server"])


@not_windows
def test_link_that_the_server_can_change_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Neither the path nor the place it leads to is writable, but a link in between is."""
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    project, release, other = (tmp_path / name for name in ("project", "release", "other"))
    for folder in (project, release, other):
        folder.mkdir()
    (project / "latest").symlink_to("../release")
    current = tmp_path / "current"
    for target in ("project/latest", project / "latest", "other/../project/latest"):
        current.unlink(missing_ok=True)
        current.symlink_to(target)
        for sandbox in (
            Sandbox(read=(current,), write=(project,)),
            Sandbox(write=(project, current)),
        ):
            with pytest.raises(ConfigError, match="writable"):
                sandbox.wrap(["server"])
        assert Sandbox(write=(project,)).can_change(current / "policy.yaml")
    monkeypatch.chdir(tmp_path)
    assert Sandbox(write=(project,)).can_change(Path("current/policy.yaml"))
    assert not Sandbox(write=(other,)).can_change(current / "policy.yaml")
    Sandbox(read=(current,), write=(other,)).wrap(["server"])
    current.unlink()
    current.symlink_to("current")
    with pytest.raises(ConfigError, match="too many links"):
        Sandbox(write=(project,)).can_change(current)


def check(folder: Path, policy: Path = Path("/nowhere/policy.yaml")) -> None:
    server = ServerConfig(command=("cmd",), sandbox=Sandbox(write=(folder,)))
    check_servers({ONLY_SERVER: server}, [policy])


@not_windows
def test_server_must_not_be_able_to_replace_bwrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first, real, last = (tmp_path / name for name in ("first", "real", "last"))
    for folder in (first, real, last):
        folder.mkdir()
    (real / "bwrap").touch(mode=0o755)
    monkeypatch.setenv("PATH", os.pathsep.join(map(str, (first, real, last))))
    for folder in (first, real):
        with pytest.raises(ConfigError, match="in PATH"):
            Sandbox(write=(folder,)).wrap(["server"])
    Sandbox(write=(last,)).wrap(["server"])


def test_server_must_not_be_able_to_change_imported_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    check(tmp_path)
    monkeypatch.syspath_prepend(str(tmp_path))
    with pytest.raises(ConfigError, match="used by the gateway"):
        check(tmp_path)
    monkeypatch.setattr(sys, "path", ["", *sys.path[1:]])
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigError, match="used by the gateway"):
        check(tmp_path)


@not_windows
def test_server_must_not_be_able_to_add_code_for_the_next_start(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    for name in ("email", "notes", "lib"):
        (tmp_path / name).mkdir()
    check(tmp_path / "email")
    with monkeypatch.context() as patch:
        patch.syspath_prepend(str(tmp_path))
        check(tmp_path / "notes")
        with pytest.raises(ConfigError, match="Python module"):
            check(tmp_path / "email")
    with monkeypatch.context() as patch:
        patch.setattr(site, "ENABLE_USER_SITE", True)
        patch.setattr(site, "getusersitepackages", lambda: str(tmp_path / "lib/new/site"))
        with pytest.raises(ConfigError, match="used by the gateway"):
            check(tmp_path / "lib")
    with monkeypatch.context() as patch:
        patch.setattr(sys, "pycache_prefix", str(tmp_path / "lib"))
        for folder in (tmp_path, tmp_path / "lib"):
            with pytest.raises(ConfigError, match="gateway"):
                check(folder)
    for variable, value in (
        ("LD_LIBRARY_PATH", f"/opt/x:{tmp_path}/lib"),
        ("LD_PRELOAD", f"/opt/x.so {tmp_path}/lib/y.so"),
    ):
        with monkeypatch.context() as patch:
            patch.setenv(variable, value)
            check(tmp_path / "notes")
            with pytest.raises(ConfigError, match="used by the gateway"):
                check(tmp_path / "lib")


@not_windows
def test_hard_link_to_a_file_of_the_gateway_is_found(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """As in the uv cache: the same file under a second name."""
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    library, cache = tmp_path / "python3", tmp_path / "cache"
    (cache / "deep").mkdir(parents=True)
    library.mkdir()
    monkeypatch.setattr(os, "__file__", str(library / "os.py"))
    for name, original in (("module.py", library / "m.py"), ("p.yaml", tmp_path / "policy.yaml")):
        original.write_text("text")
        (cache / "deep" / "copy").write_text("text")
        check(cache, tmp_path / "policy.yaml")
        link = cache / "deep" / name
        link.hardlink_to(original)
        for shared in (cache, link):
            with pytest.raises(ConfigError, match="same file"):
                check(shared, tmp_path / "policy.yaml")
        link.unlink()


@not_windows
def test_server_must_not_be_able_to_change_python(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    python, library = tmp_path / "share" / "python", tmp_path / "lib" / "python3"
    for folder in (python, library / "json", tmp_path / "data"):
        folder.mkdir(parents=True)

    with pytest.raises(ConfigError, match="inside"):
        check(Path(json.__file__).parent)
    monkeypatch.setattr(sys, "base_prefix", str(python))
    monkeypatch.setattr(os, "__file__", str(library / "os.py"))
    check(tmp_path / "data")
    for folder in (tmp_path / "share", python, tmp_path / "lib", library / "json"):
        with pytest.raises(ConfigError, match="must not"):
            check(folder)


def test_sandbox_is_required_once_asked_for(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PATH", "/nowhere")
    with pytest.raises(ConfigError, match="bubblewrap"):
        Sandbox().wrap(["server"])


@not_windows
def test_bad_paths_are_refused(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(shutil, "which", lambda _: "/usr/bin/bwrap")
    (tmp_path / "root").symlink_to("/")
    for path in (Path("/"), Path("//"), Path("/tmp/.."), tmp_path / "root", tmp_path / "missing"):  # noqa: S108
        with pytest.raises(ConfigError):
            Sandbox(read=(path,)).wrap(["server"])
        with pytest.raises(ConfigError):
            Sandbox(write=(path,)).wrap(["server"])


@pytest.mark.parametrize(
    ("options", "message"),
    [
        (["--allow-network", "--", "cmd"], "need --sandbox"),
        (["--sandbox", "--url", "https://a.example/mcp"], "only works with a tool server command"),
    ],
)
def test_mistakes_are_reported(options: list[str], message: str) -> None:
    command = [sys.executable, "-m", "bufferstop.main"]
    command += ["--policy", str(ROOT / "policies/default.yaml"), *options]
    done = subprocess.run(command, capture_output=True, text=True, timeout=30)  # noqa: S603
    assert done.returncode == 2 and message in done.stderr
