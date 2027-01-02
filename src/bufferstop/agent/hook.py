"""Claude Code hook: bufferstop-hook --policy policy.yaml --memory FOLDER

Claude Code runs this before and after each tool call, and sends the call as JSON.
"""

import argparse
import asyncio
import json
import os
import re
import shlex
import sys
from pathlib import Path
from typing import Any

from bufferstop.agent.labels import WRITES_FILES, labels_of
from bufferstop.agent.notes import is_note, writes_note
from bufferstop.audit.log import AuditLog, JsonlAuditLog
from bufferstop.detectors import Category, find_in_value
from bufferstop.detectors.classifier import looks_like_injection
from bufferstop.detectors.injection import find_injection_in_value
from bufferstop.detectors.scan import SECRET_KINDS
from bufferstop.models import Action, Decision, Label, ToolCall
from bufferstop.policy import InjectionAction, Policy, PolicyError, load_policy
from bufferstop.shared import SharedMemory
from bufferstop.stop import StopFile
from bufferstop.tokens import ConfigError

AUDIT_LOG = "hook-audit.jsonl"
_EVENTS = ("SessionStart", "PreToolUse", "PostToolUse", "PostToolUseFailure")
_TIMEOUT = 30
_HOMES = ("~", "$HOME", "${HOME}", "$env:USERPROFILE", "${env:USERPROFILE}", "%USERPROFILE%")
_SLASHES = re.compile(r"[\\/]+")
_ALLOWED = Decision(action=Action.ALLOW, rule="tool_allowed", reason="Nothing speaks against it.")
_STOPPED = Decision(
    action=Action.DENY, rule="stopped", reason="A person has stopped all tool calls."
)
_FAILED = "Blocked by Bufferstop. The security check failed, so the call was denied."


class Hook:
    def __init__(
        self,
        policy: Policy,
        memory: SharedMemory,
        audit: AuditLog,
        *,
        gateways: tuple[str, ...] = (),
        protected: tuple[Path, ...] = (),
        stop: StopFile | None = None,
    ) -> None:
        self._policy = policy
        self._rule = policy.agent_tools
        self._memory = memory
        self._audit = audit
        self._gateways = tuple(f"mcp__{name}__" for name in gateways)
        self._protected = protected
        self._stop = stop

    async def handle(self, event: dict[str, Any]) -> dict[str, Any] | None:
        """Return what to tell Claude Code, or None to leave the call to its own rules."""
        name, session = event["hook_event_name"], event["session_id"]
        if name == "SessionStart":
            # Any other session has a past. If it has no record, `seen` assumes the worst.
            if event.get("source") in ("startup", "clear"):
                self._memory.begin(session)
            return None
        call = ToolCall(name=event["tool_name"], arguments=event.get("tool_input") or {})
        if name == "PreToolUse":
            decision = await self._before(call, session, event)
            return None if decision is None else _answer(decision)
        await self._after(call, session, event.get("tool_response", event.get("error")))
        return None

    async def _before(self, call: ToolCall, session: str, event: dict[str, Any]) -> Decision | None:
        seen = self._memory.seen(session)
        stopped = self._stop is not None and await self._stop.is_stopped()
        if call.name.startswith(self._gateways) and not stopped:
            self._memory.announce(event["tool_use_id"], session)
            return None  # The gateway decides, and logs it.
        labels = labels_of(call.name, call.arguments, self._rule)
        decision = _STOPPED if stopped else self._decide(call, labels, seen, event)
        if decision.action is not Action.DENY:
            # A person may allow it, and nobody tells the hook.
            self._memory.mark(session, labels)
        await self._audit.write(call, decision, seen)
        return decision

    def _decide(
        self,
        call: ToolCall,
        labels: frozenset[Label],
        seen: frozenset[Label],
        event: dict[str, Any],
    ) -> Decision:
        reasons = []
        rule = ""
        if self._touches_protected(call, event):
            rule = "protected_file"
            reasons.append("The call names a file that Bufferstop itself depends on.")
        if Label.UNTRUSTED in seen and _changes_notes(call):
            rule = rule or "notes_after_untrusted"
            reasons.append(
                "This session has handled untrusted content, and this file gives instructions to "
                "later sessions."
            )
        if Label.EXTERNAL in labels:
            secrets = self._policy.detection.secrets.in_arguments is not Action.ALLOW
            found = find_in_value(call.arguments, SECRET_KINDS) if secrets else frozenset()
            if found:
                rule = rule or f"{Category.SECRETS}_in_arguments"
                listed = ", ".join(sorted(found))
                reasons.append(f"The call may send a secret out: {listed}.")
            # The command's own private data can leave in the same call, as with `git push`.
            if Label.UNTRUSTED in seen and Label.PRIVATE in seen | labels:
                rule = rule or "data_flow"
                reasons.append(
                    "This session has handled untrusted content, and this call can send private "
                    "data out."
                )
        if not reasons:
            return _ALLOWED
        return Decision(action=self._rule.action, rule=rule, reason=" ".join(reasons))

    async def _after(self, call: ToolCall, session: str, result: Any) -> None:
        """A file or a command's output can hold instructions too."""
        injection = self._policy.detection.injection
        if call.name.startswith(self._gateways) or injection.in_results is InjectionAction.ALLOW:
            return
        seen = self._memory.seen(session)
        if Label.UNTRUSTED in seen or call.name in WRITES_FILES:
            return
        found = find_injection_in_value(result)
        if not found and injection.classifier and looks_like_injection(result):
            found = frozenset({"classifier"})
        if not found:
            return
        self._memory.mark(session, {Label.UNTRUSTED})
        reason = (
            "The session now counts as untrusted. The result seems to contain instructions for "
            f"the agent: {', '.join(sorted(found))}."
        )
        decision = Decision(action=Action.ALLOW, rule="injection_in_result", reason=reason)
        await self._audit.write(call, decision, seen)

    def _touches_protected(self, call: ToolCall, event: dict[str, Any]) -> bool:
        folder = Path(event.get("cwd") or ".")
        if call.name in WRITES_FILES:
            named = call.arguments.get("file_path") or call.arguments.get("notebook_path")
            if not isinstance(named, str):
                return True
            path = (folder / Path(named).expanduser()).resolve()
            return any(path.is_relative_to(kept) for kept in self._protected)
        command = call.arguments.get("command")
        # Reading them is harmless, but telling reading from writing in a command is not reliable.
        return isinstance(command, str) and any(
            name in _plain(command) for kept in self._protected for name in _names_of(kept)
        )


def _changes_notes(call: ToolCall) -> bool:
    if call.name in WRITES_FILES:
        path = call.arguments.get("file_path")
        return isinstance(path, str) and is_note(path)
    command = call.arguments.get("command")
    return isinstance(command, str) and writes_note(command)


def _names_of(path: Path) -> list[str]:
    """The usual ways to write a path in a command."""
    names = [str(path), f"{path.parent.name}/{path.name}"]
    home = Path.home().resolve()
    if path.is_relative_to(home):
        names += [f"{start}/{path.relative_to(home)}" for start in _HOMES]
    if path.drive:  # Git Bash writes C:\Users as /c/Users.
        names.append(f"/{path.drive.rstrip(':')}/{path.relative_to(path.anchor)}")
    return [_plain(name) for name in names]


def _plain(text: str) -> str:
    """One way to write a path, as Windows has several. Case does not matter there or on macOS."""
    return _SLASHES.sub("/", text).casefold()


def _answer(decision: Decision) -> dict[str, Any] | None:
    if decision.action is Action.ALLOW:
        return None  # Saying "allow" would skip Claude Code's own questions.
    return _say("deny" if decision.action is Action.DENY else "ask", decision.reason)


def _say(decision: str, reason: str) -> dict[str, Any]:
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": decision,
            "permissionDecisionReason": f"Bufferstop: {reason}",
        }
    }


def _settings(command: list[str]) -> dict[str, Any]:
    hook: dict[str, Any] = {
        "type": "command",
        # On Windows, which shell would run it depends on what is installed, so none is used.
        **(
            {"command": command[0], "args": command[1:]}
            if sys.platform == "win32"
            else {"command": shlex.join(command)}
        ),
        "timeout": _TIMEOUT,
        "onFailure": "block",
    }
    after = {key: value for key, value in hook.items() if key != "onFailure"}
    return {
        "hooks": {
            name: [{"matcher": "*", "hooks": [hook if name == "PreToolUse" else after]}]
            if name != "SessionStart"
            else [{"hooks": [after]}]
            for name in _EVENTS
        }
    }


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bufferstop-hook", description="Check the tools that are built into Claude Code."
    )
    parser.add_argument("--policy", type=Path, required=True, metavar="FILE")
    parser.add_argument(
        "--memory",
        type=Path,
        required=True,
        metavar="FOLDER",
        help="what each session has touched. Give the gateway the same folder",
    )
    parser.add_argument(
        "--gateway",
        action="append",
        default=[],
        metavar="NAME",
        help="name of a Bufferstop gateway in Claude Code's MCP settings (repeatable)",
    )
    parser.add_argument("--stop-file", type=Path, metavar="FILE")
    parser.add_argument(
        "--settings",
        action="store_true",
        help="print the settings that make Claude Code run this hook, then exit",
    )
    args = parser.parse_args(argv)
    if any("__" in name or not name for name in args.gateway):
        parser.error("a gateway's name must not be empty or contain '__'")
    if args.stop_file is not None and not args.stop_file.parent.is_dir():
        parser.error("the folder of --stop-file does not exist")
    return args


def _print_settings(args: argparse.Namespace, program: list[str]) -> None:
    load_policy(args.policy)
    command = [*program, "--policy", str(args.policy.resolve())]
    command += ["--memory", str(args.memory.resolve())]
    for name in args.gateway:
        command += ["--gateway", name]
    if args.stop_file is not None:
        command += ["--stop-file", str(args.stop_file.absolute())]
    print(json.dumps(_settings(command), indent=2))


def _own_path() -> str:
    path = Path(sys.argv[0]).resolve()
    # Windows starters leave the ending out, but Claude Code needs it.
    return str(path.with_suffix(".exe") if sys.platform == "win32" and not path.suffix else path)


def _protected(args: argparse.Namespace) -> tuple[Path, ...]:
    folders = {Path.home(), Path(os.environ.get("CLAUDE_PROJECT_DIR") or ".").resolve()}
    paths = [args.policy, args.memory, args.stop_file]
    paths += [
        folder / ".claude" / name
        for folder in folders
        for name in ("settings.json", "settings.local.json")
    ]
    return tuple(path.resolve() for path in paths if path is not None)


def main(argv: list[str] | None = None, program: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.settings:
        try:
            _print_settings(args, program or [_own_path()])
        except PolicyError as exc:
            print(f"bufferstop-hook: {exc}", file=sys.stderr)
            return 2
        return 0
    before = True  # Until it is known, a failure must block.
    try:
        event = json.load(sys.stdin)
        before = event["hook_event_name"] == "PreToolUse"
        memory = SharedMemory(args.memory)
        # Without the audit key: the hook runs in the agent's environment, which the agent can read.
        audit = JsonlAuditLog(args.memory / AUDIT_LOG, event["session_id"])
        try:
            hook = Hook(
                load_policy(args.policy),
                memory,
                audit,
                gateways=tuple(args.gateway),
                protected=_protected(args),
                stop=None if args.stop_file is None else StopFile(args.stop_file),
            )
            answer = asyncio.run(hook.handle(event))
        finally:
            audit.close()
    except Exception as exc:
        # Only known errors are shown in full: others could quote what a tool was sent.
        known = isinstance(exc, PolicyError | ConfigError)
        print(f"bufferstop-hook: {exc if known else type(exc).__name__}", file=sys.stderr)
        if not before:
            return 1
        answer = _say("deny", _FAILED.removeprefix("Blocked by Bufferstop. "))
    if answer is not None:
        print(json.dumps(answer))
    return 0


if __name__ == "__main__":
    sys.exit(main())
