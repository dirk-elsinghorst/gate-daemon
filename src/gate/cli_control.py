"""``gate stop``, ``gate resume`` and ``gate session unfreeze`` (``SPEC.md`` §29.7).

The commands authenticate with the daemon's per-boot token, read from
``<config_dir>/run/admin.token``. The token is never printed, and never sent over plaintext HTTP to
another host or through a proxy.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

import httpx

from gate.admin_token import TOKEN_FILE, read_token
from gate.cli_types import DAEMON_URL, agent_shell, api_url, daemon_url
from gate.halt import sanitize_operator, sanitize_reason
from gate.policy_files import config_dir
from gate.service import daemon_url as service_url
from gate.service import read_state

__all__ = ["add_parsers", "run"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
EXIT_USAGE: Final = 2
REQUEST_TIMEOUT_S: Final = 10.0
_WILDCARD_HOSTS: Final = {"0.0.0.0": "127.0.0.1", "::": "::1"}  # noqa: S104  # not a bind


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _reason(value: str) -> str:
    try:
        return sanitize_reason(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from None


def _session(value: str) -> str:
    if not value:
        raise argparse.ArgumentTypeError("the session id must not be empty")
    return value


def add_parsers(commands: Any, handler: Any) -> None:
    """Register the three commands.

    Parameters
    ----------
    commands : argparse._SubParsersAction
        Subparsers of the root parser.
    handler : Callable
        Handler shared by the commands.
    """
    stop = commands.add_parser(
        "stop", help="stop all agents, or one session (the daemon keeps running)"
    )
    target = stop.add_mutually_exclusive_group(required=True)
    target.add_argument("--all", action="store_true", help="stop every session, including new ones")
    target.add_argument("--session", type=_session, metavar="ID", help="stop only this session")
    resume = commands.add_parser("resume", help="let agents work again after `gate stop --all`")
    session = commands.add_parser("session", help="let one stopped or frozen session work again")
    session_commands = session.add_subparsers(dest="session_command", required=True)
    unfreeze = session_commands.add_parser(
        "unfreeze", help="let a session work again after a stop or too many denials"
    )
    unfreeze.add_argument("session_id", type=_session, help="session id, as in audit.jsonl")
    for parser in (stop, resume, unfreeze):
        parser.add_argument(
            "--reason", required=True, type=_reason, help="why; recorded in the audit log"
        )
        parser.add_argument(
            "--daemon-url",
            type=daemon_url,
            metavar="URL",
            help="URL where the daemon listens (default: the one `gate up` started)",
        )
        parser.set_defaults(handler=handler)


def _recorded_url(run_dir: Path) -> str:
    """Return where the background daemon answers on this host (default ``DAEMON_URL``)."""
    state = read_state(run_dir)
    if state is None:
        return DAEMON_URL
    host, port, url = state.get("host"), state.get("port"), state.get("url")
    if host in _WILDCARD_HOSTS and isinstance(port, int):  # listens everywhere, loopback included
        return service_url(_WILDCARD_HOSTS[host], port)
    return url if isinstance(url, str) else DAEMON_URL


def _operator() -> str:
    try:
        return sanitize_operator(getpass.getuser())
    except (OSError, KeyError, ImportError):  # no user name for this process
        return sanitize_operator("")


def _request(args: argparse.Namespace) -> tuple[str, dict[str, str]]:
    """Return the route and the JSON body of a command."""
    body = {"reason": args.reason, "operator": _operator()}
    if args.command == "resume":
        return "/admin/resume", body
    if args.command == "session":
        return f"/admin/sessions/{quote(args.session_id, safe='')}/unfreeze", body
    if args.session is None:
        return "/admin/stop", {**body, "scope": "all"}
    return "/admin/stop", {**body, "scope": "session", "session_id": args.session}


def _post(client: Any, url: str, body: dict[str, str], token: str) -> Any:
    headers = {"Authorization": f"Bearer {token}"}
    if client is not None:
        return client.post(url, json=body, headers=headers)
    # trust_env=False: a proxy variable must not route the token through another process.
    with httpx.Client(timeout=REQUEST_TIMEOUT_S, trust_env=False) as default:
        return default.post(url, json=body, headers=headers)


def _report(args: argparse.Namespace, answer: dict[str, Any]) -> int:
    if args.command == "resume":
        print("Agents resumed; normal enforcement applies.")
        frozen = answer["frozen_sessions"]
        if frozen:
            noun = "session stays" if frozen == 1 else "sessions stay"
            print(f"{frozen} {noun} frozen; use `gate session unfreeze ID --reason ...`.")
    elif args.command == "session":
        print(f"Session {args.session_id!r} unfrozen.")
    elif args.session is None:
        print("All agents stopped. The daemon keeps running; lift this with `gate resume`.")
    else:
        print(f"Session {args.session!r} stopped; lift this with `gate session unfreeze`.")
    code = EXIT_OK
    if not answer["persisted"]:
        _err("warning: the change is active but not saved; restarting the daemon would undo it")
        code = EXIT_ERROR
    if answer["receipt"] is None:
        _err("warning: the change is active but no audit receipt was written")
        code = EXIT_ERROR
    else:
        print(f"Audit receipt: line {answer['receipt']['seq']}.")
    return code


def run(args: argparse.Namespace) -> int:
    """Run one control command.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments (with the ``http_client`` seam, duck-typed on ``post``).

    Returns
    -------
    int
        ``0`` when done; ``1`` if the daemon cannot be used, there is nothing to lift, or the
        change was not fully recorded; ``2`` in an agent shell or for an unsafe URL.
    """
    variable = agent_shell()
    if variable is not None:
        _err(f"{variable} is set: only a human may stop or resume agents, in their own terminal")
        return EXIT_USAGE
    run_dir = config_dir() / "run"
    base = args.daemon_url or _recorded_url(run_dir)
    try:
        api_url(base)
    except argparse.ArgumentTypeError:
        _err(f"refusing to send the admin token to {base}: use https:// or a loopback address")
        return EXIT_USAGE
    token = read_token(run_dir)
    if token is None:
        _err(f"no admin token at {run_dir / TOKEN_FILE}; is the daemon running (`gate status`)?")
        return EXIT_ERROR
    route, body = _request(args)
    try:
        response = _post(getattr(args, "http_client", None), f"{base}{route}", body, token)
        status = response.status_code
        answer = response.json() if status in (200, 409) else {}
        if status == 200:
            return _report(args, answer)
    except Exception as exc:  # any transport or decoding failure
        _err(f"cannot reach the daemon at {base} ({type(exc).__name__})")
        return EXIT_ERROR
    if status == 401:
        _err("the daemon rejected the admin token (HTTP 401); is another daemon at this address?")
    elif status == 409:
        _err(f"nothing was changed: {answer.get('error', 'nothing to lift')}")
    else:
        _err(f"the daemon answered HTTP {status}; nothing was confirmed")
    return EXIT_ERROR
