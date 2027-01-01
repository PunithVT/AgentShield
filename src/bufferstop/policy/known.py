"""Labels for widely used tool servers, chosen by reading what their tools do.

The server is known by the command that the user typed, never by what the server says about
itself. Tools that are missing here, such as new ones, are guessed from their name.
"""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from bufferstop.models import Label

_U, _P, _E, _D = Label.UNTRUSTED, Label.PRIVATE, Label.EXTERNAL, Label.DESTRUCTIVE


@dataclass(frozen=True)
class KnownServer:
    package: str
    labels: Mapping[str, frozenset[Label]]
    remark: str  # What the person should check.


def _labels(*groups: tuple[str, set[Label]]) -> dict[str, frozenset[Label]]:
    return {name: frozenset(labels) for names, labels in groups for name in names.split()}


# Dropping a file on a page uploads it, which the name does not say.
_DROP = _labels(("browser_drop", set(Label)))
# Only for a browser without the user's logins. What it shows is then public, and a click
# cannot use an account. Running code and sending files are left to the guess, which is strict.
_PLAYWRIGHT = _DROP | _labels(
    (
        "browser_console_messages browser_find browser_network_request browser_network_requests "
        "browser_snapshot browser_take_screenshot browser_wait_for",
        {_U},
    ),
    (
        "browser_click browser_drag browser_fill_form browser_handle_dialog browser_hover "
        "browser_navigate browser_navigate_back browser_press_key browser_select_option "
        "browser_tabs browser_type",
        {_U, _E},
    ),
    ("browser_close browser_emulate_media browser_resize", set()),
)
# These change files on this computer and send nothing out.
_FILESYSTEM = _labels(("edit_file move_file write_file", {_D}), ("create_directory", set()))
_KNOWN = {
    "@playwright/mcp": KnownServer(
        "@playwright/mcp",
        _PLAYWRIGHT,
        "Pages count as public. Add `private` to the tools that read them if the browser can "
        "open internal sites.",
    ),
    "@modelcontextprotocol/server-filesystem": KnownServer(
        "@modelcontextprotocol/server-filesystem",
        _FILESYSTEM,
        "Keep `external` on the tools that write if the folder is shared or synced.",
    ),
}
# A version, but not another source, such as "npm:other-package" or a URL.
_PACKAGE = re.compile(r"(@[\w.-]+/[\w.-]+)(?:@[\w.^~-]+)?", re.ASCII)
# None of these lets the browser use an account. --no-sandbox and others are left out on purpose.
_WITHOUT_LOGINS = re.compile(
    r"--(?:isolated|headless|browser=\w+|viewport-size=[\dx,]+|device=[\w ]+)", re.ASCII
)


def known_server(command: Sequence[str], env: Sequence[str]) -> KnownServer | None:
    """Recognise `npx [-y] package[@version] options`."""
    if not command or command[0] not in ("npx", "bunx"):
        return None
    words = list(command[1:])
    while words and words[0] in ("-y", "--yes"):
        words.pop(0)
    package = _PACKAGE.fullmatch(words.pop(0)) if words else None
    known = _KNOWN.get(package[1]) if package is not None else None
    if known is not None and known.labels is _PLAYWRIGHT:
        # A setting in the environment could bring the logins back.
        safe = all(_WITHOUT_LOGINS.fullmatch(word) for word in words) and not env
        if not safe or "--isolated" not in words:
            return KnownServer(
                known.package,
                _DROP,
                "The browser may be signed in to your accounts, so the draft is strict. With "
                "--isolated as an option of the server, it allows ordinary browsing.",
            )
    return known
