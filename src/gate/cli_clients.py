"""``gate init --client``: hook files of the other coding agents (``SPEC.md`` §32.4).

Merging keeps every key and hook that GATE did not write. Claude Code's file is written by
``gate.cli_init``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from gate.cli_types import DAEMON_URL
from gate.hook_client import UNAVAILABLE

__all__ = [
    "CLIENTS",
    "HookFileError",
    "client_of",
    "find_hook_file",
    "hook_file",
    "merged",
    "notes",
    "open_hooks",
]

CLIENTS: Final = ("gemini", "cursor", "codex", "antigravity")
#: Seconds the client waits; longer than ``gate hook`` waits for the daemon.
CLIENT_TIMEOUT_S: Final = 15
ANTIGRAVITY_HOOK: Final = "gate-daemon"
_PLAIN_ADDRESS: Final = re.compile(r"[A-Za-z0-9.:\[\]_-]+")


class HookFileError(Exception):
    """The hook file cannot be merged; nothing was written."""


@dataclass(frozen=True, slots=True)
class _Client:
    """Where a client reads hooks, below the project and below the home directory."""

    project: str
    home: str


_FILES: Final = {
    "gemini": _Client(".gemini/settings.json", ".gemini/settings.json"),
    "cursor": _Client(".cursor/hooks.json", ".cursor/hooks.json"),
    "codex": _Client(".codex/hooks.json", ".codex/hooks.json"),
    "antigravity": _Client(".agents/hooks.json", ".gemini/config/hooks.json"),
}


def hook_file(client: str, directory: Path | None) -> Path:
    """Return the hook file of a client.

    Parameters
    ----------
    client : str
        One of ``CLIENTS``.
    directory : Path or None
        Project directory, or ``None`` for the user's own file.

    Returns
    -------
    Path
        The file (it may not exist). Codex's own ``CODEX_HOME`` is honored.
    """
    if directory is not None:
        return directory / _FILES[client].project
    if client == "codex" and os.environ.get("CODEX_HOME"):
        return Path(os.environ["CODEX_HOME"]) / "hooks.json"
    return Path.home() / _FILES[client].home


def _command(client: str, url: str) -> str:
    command = f"gate hook --client {client}"
    return command if url == DAEMON_URL else f"{command} --daemon-url {url}"


def _denying(command: str) -> str:
    """Add a deny for the case that ``gate`` itself cannot start.

    Antigravity runs the tool if a hook fails. It uses ``sh``, or ``cmd.exe`` on Windows, and
    those quote differently.
    """
    deny = json.dumps({"decision": "deny", "reason": UNAVAILABLE})
    return f"{command} || echo {deny}" if sys.platform == "win32" else f"{command} || echo '{deny}'"


def _curl(url: str, route: str, timeout: int, fallback: Mapping[str, str]) -> str:
    post = "curl -sSf -m {} -H 'Content-Type: application/json' --data-binary @- {}/hook/gemini/{}"
    request = post.format(timeout, url, route)
    return f"out=$({request}) && printf '%s' \"$out\" || echo '{json.dumps(fallback)}'"


def _group(command: str, *, matcher: bool = True, **options: object) -> dict[str, Any]:
    hook = {"type": "command", "command": command, **options}
    return {"matcher": "*", "hooks": [hook]} if matcher else {"hooks": [hook]}


def _hooks(client: str, url: str) -> dict[str, dict[str, Any]]:
    """Return GATE's entry for each event of a client."""
    if client == "gemini":
        allow = {"decision": "allow"}
        deny = {"decision": "deny", "reason": "GATE daemon unreachable"}
        return {
            "BeforeAgent": _group(_curl(url, "before-agent", 5, allow), matcher=False),
            "BeforeTool": _group(_curl(url, "before-tool", 10, deny)),
            "AfterTool": _group(_curl(url, "after-tool", 5, allow)),
        }
    command = _command(client, url)
    timed: dict[str, Any] = {"timeout": CLIENT_TIMEOUT_S}
    if client == "cursor":
        hook = {"command": command, **timed}
        blocking = {**hook, "failClosed": True}
        return {
            "beforeSubmitPrompt": hook,
            "preToolUse": blocking,
            "beforeMCPExecution": blocking,
            "postToolUse": hook,
            "afterMCPExecution": hook,
        }
    if client == "codex":
        return {
            "UserPromptSubmit": _group(command, matcher=False, **timed),
            "PreToolUse": _group(command, **timed, onFailure="block"),
            "PostToolUse": _group(command, **timed, onFailure="block"),
        }
    return {
        "PreInvocation": {"type": "command", "command": command, **timed},
        "PreToolUse": _group(_denying(command), **timed),
        "PostToolUse": _group(command, **timed),
    }


def _is_ours(client: str, hook: Any) -> bool:
    command = hook.get("command") if isinstance(hook, Mapping) else None
    if not isinstance(command, str):
        return False
    return ("/hook/gemini/" if client == "gemini" else f"gate hook --client {client}") in command


def _without_ours(client: str, events: Any, where: str) -> dict[str, list[Any]]:
    """Return an ``event -> entries`` object without GATE's hooks."""
    if not isinstance(events, Mapping):
        raise HookFileError(f"{where} must be a JSON object")
    kept: dict[str, list[Any]] = {}
    for event, entries in events.items():
        if not isinstance(entries, list):
            raise HookFileError(f"'{event}' in {where} must be a JSON array")
        kept[event] = []
        for entry in entries:
            inner = entry.get("hooks") if isinstance(entry, Mapping) else None
            if isinstance(inner, list):
                foreign = [hook for hook in inner if not _is_ours(client, hook)]
                if foreign or not inner:
                    kept[event].append({**entry, "hooks": foreign})
            elif not _is_ours(client, entry):
                kept[event].append(entry)
    return kept


def _load(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise HookFileError(f"{path} is not valid JSON ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise HookFileError(f"{path} must contain a JSON object")
    return data


def merged(client: str, path: Path, url: str) -> str:
    """Return the hook file ``path`` with GATE's hooks merged in; writes nothing.

    Parameters
    ----------
    client : str
        One of ``CLIENTS``.
    path : Path
        Hook file (it may not exist).
    url : str
        Daemon base URL.

    Returns
    -------
    str
        The new file contents: other keys and hooks unchanged, GATE's own hooks replaced.

    Raises
    ------
    HookFileError
        If the file does not have the client's format, or the URL cannot go into a command.
    """
    if not _PLAIN_ADDRESS.fullmatch(urlsplit(url).netloc):
        raise HookFileError("--daemon-url has characters that are not safe in a hook command")
    data = _load(path)
    ours = _hooks(client, url)
    if client == "antigravity":  # {"<name>": {"<event>": [...]}}
        data[ANTIGRAVITY_HOOK] = {event: [entry] for event, entry in ours.items()}
    else:
        events = _without_ours(client, data.get("hooks", {}), f"'hooks' of {path}")
        for event, entry in ours.items():
            events[event] = [*events.get(event, []), entry]
        if client == "cursor":
            data.setdefault("version", 1)
        data["hooks"] = events
    return json.dumps(data, indent=2) + "\n"


def notes(client: str) -> list[str]:
    """Return what the user must know or do after the file was written.

    Parameters
    ----------
    client : str
        One of ``CLIENTS``.

    Returns
    -------
    list[str]
        Lines to print.
    """
    lines = {
        "gemini": ["The hooks need `curl` and a POSIX shell (Windows: WSL2)."],
        "cursor": ["Cursor reloads the file by itself. ASK rules deny: Cursor does not ask here."],
        "codex": [
            "Codex runs a new or changed hook only after you trust it: open `codex`, run /hooks",
            "and trust the three entries. `onFailure: block` needs Codex 0.173 or newer.",
        ],
        "antigravity": ["Antigravity loads the file only for a trusted workspace; check /hooks."],
    }[client]
    if client != "gemini" and shutil.which("gate") is None:
        lines.append("WARNING: `gate` is not on your PATH, so the hooks cannot start it.")
    return lines


def find_hook_file(directory: Path) -> Path | None:
    """Return the first hook file below ``directory`` that runs ``gate hook``.

    Parameters
    ----------
    directory : Path
        Project directory.

    Returns
    -------
    Path or None
        The file, if any.
    """
    for client in ("cursor", "codex", "antigravity"):
        path = hook_file(client, directory)
        try:
            if path.is_file() and f"gate hook --client {client}" in path.read_text("utf-8"):
                return path
        except (OSError, ValueError):
            continue
    return None


def client_of(path: Path) -> str | None:
    """Return whose hook file ``path`` is, judging by its directory and name.

    Parameters
    ----------
    path : Path
        Any path.

    Returns
    -------
    str or None
        ``"cursor"``, ``"codex"``, ``"antigravity"`` or ``None``.
    """
    parents = {".cursor": "cursor", ".codex": "codex", ".agents": "antigravity"}
    if path.name != "hooks.json":
        return None
    if path.parent.name == "config" and path.parent.parent.name == ".gemini":
        return "antigravity"
    return parents.get(path.parent.name)


def open_hooks(client: str, path: Path) -> str | None:
    """Return why GATE's pre-tool hooks in ``path`` would not block, or ``None``.

    Parameters
    ----------
    client : str
        ``"cursor"``, ``"codex"`` or ``"antigravity"``.
    path : Path
        Its hook file.

    Returns
    -------
    str or None
        The problem.
    """
    try:
        data = _load(path)
        definitions = list(data.values()) if client == "antigravity" else [data["hooks"]]
        event = "preToolUse" if client == "cursor" else "PreToolUse"
        ours = [
            hook
            for definition in definitions
            if definition.get("enabled", True) is not False
            for entry in definition.get(event, [])
            for hook in entry.get("hooks", [entry])
            if _is_ours(client, hook)
        ]
    except (HookFileError, KeyError, TypeError, AttributeError) as exc:
        return f"{path} is not a valid hooks file ({type(exc).__name__})"
    if not ours:
        return f"{path} registers no {event} hook that runs `gate hook`"
    flag = {"cursor": ("failClosed", True), "codex": ("onFailure", "block")}.get(client)
    if flag is not None and any(hook.get(flag[0]) != flag[1] for hook in ours):
        return f'a {event} hook in {path} lacks "{flag[0]}": {json.dumps(flag[1])} (fail open)'
    return None
