"""``gate hook``: pass one hook event from a coding agent to the daemon (``SPEC.md`` §32.3).

Standard library only: an agent starts this program for every tool call. It prints exactly one
JSON object, the client's own reply format, and exits ``0``. If it gets no usable answer from the
daemon, that object denies the tool call. Event contents never reach stderr.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from threading import Thread
from typing import Any, Final
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import ProxyHandler, Request, build_opener

from gate.cli_types import DAEMON_URL, LOOPBACK_HOSTS, daemon_url

__all__ = ["CLIENTS", "DEFAULT_TIMEOUT_S", "add_arguments", "main", "run"]

DEFAULT_TIMEOUT_S: Final = 10.0
#: Client -> hook event -> daemon route.
ROUTES: Final[dict[str, dict[str, str]]] = {
    "cursor": {
        "preToolUse": "pre-tool",
        "beforeShellExecution": "pre-tool",
        "beforeMCPExecution": "pre-tool",
        "beforeReadFile": "pre-tool",
        "postToolUse": "post-tool",
        "afterShellExecution": "post-tool",
        "afterMCPExecution": "post-tool",
        "beforeSubmitPrompt": "prompt",
    },
    "codex": {
        "PreToolUse": "pre-tool",
        "PostToolUse": "post-tool",
        "UserPromptSubmit": "prompt",
    },
    "antigravity": {
        "PreToolUse": "pre-tool",
        "PostToolUse": "post-tool",
        "PreInvocation": "prompt",
    },
}
CLIENTS: Final = tuple(ROUTES)
UNAVAILABLE: Final = "Blocked: gate-daemon could not check this action. Ask the user to look at it."


class _HookError(Exception):
    """No usable answer; the message holds no event content."""


def _fallback(client: str, route: str) -> dict[str, Any]:
    """Return the reply without a daemon: deny a call, withhold a result, let a prompt pass.

    A missed prompt only makes ``require_origin`` stricter. Cursor cannot withhold a result.
    """
    if client == "cursor":
        if route == "pre-tool":
            messages = {"user_message": UNAVAILABLE, "agent_message": UNAVAILABLE}
            return {"permission": "deny", **messages}
        return {"continue": True} if route == "prompt" else {}
    if route == "prompt":
        return {}
    if client == "codex":
        if route == "post-tool":
            return {"continue": False, "stopReason": UNAVAILABLE}
        deny = {"permissionDecision": "deny", "permissionDecisionReason": UNAVAILABLE}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", **deny}}
    if route == "post-tool":
        return {"overwriteResult": UNAVAILABLE}
    return {"decision": "deny", "reason": UNAVAILABLE}


def _read_event() -> dict[str, Any]:
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise _HookError("the hook input is not valid JSON") from None
    if not isinstance(event, dict):
        raise _HookError("the hook input is not a JSON object")
    return event


def _route(client: str, event: dict[str, Any]) -> str:
    name = event.get("hook_event_name") or event.get("hookEventName")
    route = ROUTES[client].get(name) if isinstance(name, str) else None
    if route is None:
        raise _HookError(f"unknown hook event for {client}; see `gate hook --help`")
    return route


def _exchange(url: str, event: dict[str, Any], timeout: float) -> dict[str, Any]:
    # A proxy from the environment must not get events meant for this machine.
    local = urlsplit(url).hostname in LOOPBACK_HOSTS
    opener = build_opener(ProxyHandler({})) if local else build_opener()
    headers = {"Content-Type": "application/json"}
    request = Request(url, json.dumps(event).encode(), headers, method="POST")  # noqa: S310
    try:
        with opener.open(request, timeout=timeout) as response:
            reply = json.loads(response.read())
    except HTTPError as exc:
        with exc:
            raise _HookError(f"gate-daemon refused the event (HTTP {exc.code})") from None
    except (OSError, ValueError, RecursionError) as exc:
        name = type(exc).__name__
        raise _HookError(f"no answer from gate-daemon ({name}); is it running? `gate up`") from None
    if not isinstance(reply, dict):
        raise _HookError("gate-daemon did not answer with a JSON object")
    return reply


def _ask_daemon(url: str, event: dict[str, Any], timeout: float) -> dict[str, Any]:
    """Return the daemon's reply within ``timeout`` seconds overall, slow lookups included."""
    outcome: list[dict[str, Any] | Exception] = []

    def work() -> None:
        try:
            outcome.append(_exchange(url, event, timeout))
        except Exception as exc:
            outcome.append(exc)

    worker = Thread(target=work, daemon=True)
    worker.start()
    worker.join(timeout)
    if not outcome:
        raise _HookError(f"gate-daemon did not answer within {timeout:g} seconds")
    if isinstance(outcome[0], Exception):
        raise outcome[0]
    return outcome[0]


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not 0 < seconds <= 600:
        raise argparse.ArgumentTypeError("must be between 0 and 600 seconds")
    return seconds


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the options of ``gate hook``.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        The command's parser.
    """
    parser.add_argument(
        "--client", required=True, choices=CLIENTS, help="coding agent that runs the hook"
    )
    parser.add_argument(
        "--daemon-url",
        type=daemon_url,
        default=DAEMON_URL,
        help="URL where the daemon listens (default: %(default)s)",
    )
    parser.add_argument(
        "--timeout",
        type=_seconds,
        default=DEFAULT_TIMEOUT_S,
        metavar="SECONDS",
        help="deny the call if the daemon takes longer (default: %(default)g)",
    )


def run(args: argparse.Namespace) -> int:
    """Answer one hook event.

    Parameters
    ----------
    args : argparse.Namespace
        ``client``, ``daemon_url`` and ``timeout``.

    Returns
    -------
    int
        Always ``0``: clients ignore the reply of a hook that exits otherwise.
    """
    client: str = args.client
    route = "pre-tool"
    try:
        event = _read_event()
        route = _route(client, event)
        reply = _ask_daemon(f"{args.daemon_url}/hook/{client}/{route}", event, args.timeout)
    except Exception as exc:  # whatever happened, the call must not run unchecked
        reply = _fallback(client, route)
        detail = str(exc) if isinstance(exc, _HookError) else type(exc).__name__
        print(f"gate hook: {detail}", file=sys.stderr)
    print(json.dumps(reply), flush=True)
    return 0


def main(argv: Sequence[str]) -> int:
    """Run ``gate hook`` without the rest of the CLI.

    Parameters
    ----------
    argv : Sequence[str]
        Arguments after ``gate hook``.

    Returns
    -------
    int
        Exit code.
    """
    parser = argparse.ArgumentParser(prog="gate hook")
    add_arguments(parser)
    return run(parser.parse_args(argv))
