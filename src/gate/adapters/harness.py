"""What the Cursor, Codex and Antigravity adapters share (``SPEC.md`` §32.1).

The policy language names tools as Claude Code does (``Bash``, ``Read``, ``Write``, ``Edit``,
``mcp__<server>__<tool>``). Each adapter translates its client's names, so one policy covers all.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable, Mapping
from typing import Any, Final

from fastapi import HTTPException

from gate.adapters.gemini import ASK_DENY_REASON, OPAQUE_DENY_REASON
from gate.models import GateEvent, GateVerdict
from gate.scheduler import Scheduler

__all__ = [
    "HOOK_CONFIG_GLOBS",
    "UNKNOWN_SERVER",
    "arguments",
    "decide",
    "decoded",
    "deny_reason",
    "halted",
    "mcp_action",
    "record",
    "renamed",
    "session",
    "unreadable",
]

#: Files that switch the hooks of these clients on and off. ``gate.main`` protects them.
HOOK_CONFIG_GLOBS: Final = (
    ".cursor",
    ".cursor/hooks.json",
    ".codex",
    ".codex/hooks.json",
    ".codex/config.toml",
    ".agents",
    ".agents/hooks.json",
    ".gemini/config/hooks.json",
)
UNKNOWN_SERVER: Final = "unknown"
_NOT_A_NAME: Final = re.compile(r"[^A-Za-z0-9_-]")


def unreadable(what: str) -> HTTPException:
    """Return the error for an event GATE cannot judge; ``gate hook`` turns it into a deny.

    Parameters
    ----------
    what : str
        The field, never its value.

    Returns
    -------
    HTTPException
        Status ``422``.
    """
    return HTTPException(status_code=422, detail=f"{what} cannot be read")


def session(client: str, identifier: str | None) -> str:
    """Return the session id of a client's conversation.

    Parameters
    ----------
    client : str
        Client name.
    identifier : str or None
        The client's own id.

    Returns
    -------
    str
        ``<client>:<id>``, or ``<client>:default`` without an id.
    """
    return f"{client}:{identifier or 'default'}"


def mcp_action(server: str | None, tool: str) -> str:
    """Return the policy name of an MCP tool.

    Parameters
    ----------
    server : str or None
        Server name, if the client sends it.
    tool : str
        Tool name.

    Returns
    -------
    str
        ``mcp__<server>__<tool>`` with other characters than ``A-Za-z0-9_-`` replaced by ``_``.
    """
    names = (_NOT_A_NAME.sub("_", name) for name in (server or UNKNOWN_SERVER, tool))
    return "mcp__" + "__".join(names)


def arguments(value: Any) -> dict[str, Any]:
    """Return tool arguments sent as an object or as a JSON string.

    Parameters
    ----------
    value : Any
        The client's field; ``None`` and ``""`` mean no arguments.

    Returns
    -------
    dict[str, Any]
        The arguments.

    Raises
    ------
    HTTPException
        If they are anything else (``422``, so the call is denied).
    """
    if value is None or value == "":
        return {}
    parsed = decoded(value)
    if not isinstance(parsed, dict):
        raise unreadable("tool arguments")
    return parsed


def decoded(value: Any) -> Any:
    """Return the value of a JSON string, or ``value`` itself if it is none.

    Parameters
    ----------
    value : Any
        A field that a client may send JSON-encoded.

    Returns
    -------
    Any
        The decoded value.
    """
    if not isinstance(value, str):
        return value
    try:
        return json.loads(value)
    except (ValueError, RecursionError):
        return value


def renamed(payload: Mapping[str, Any], names: Mapping[str, str]) -> dict[str, Any]:
    """Return ``payload`` with some keys renamed; the other keys stay.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Tool arguments.
    names : Mapping[str, str]
        Client key -> policy key.

    Returns
    -------
    dict[str, Any]
        A new mapping. The client's own key wins over an extra argument with the policy's name.
    """
    kept = {key: value for key, value in payload.items() if key not in names}
    return {**kept, **{new: payload[old] for old, new in names.items() if old in payload}}


def deny_reason(verdict: GateVerdict) -> str | None:
    """Return what the agent is told, or ``None`` if the call may run.

    Parameters
    ----------
    verdict : GateVerdict
        Final scheduler verdict.

    Returns
    -------
    str or None
        ``None`` for ``ALLOW`` and shadowed verdicts. ``ASK`` denies: none of these clients
        reliably asks for a human before a tool call. Only ``ESCALATE`` shows its reason.
    """
    if verdict.decision == "ALLOW" or verdict.shadow:
        return None
    if verdict.decision == "ESCALATE":
        return verdict.reason
    return ASK_DENY_REASON if verdict.decision == "ASK" else OPAQUE_DENY_REASON


async def decide(scheduler: Scheduler, events: Iterable[GateEvent]) -> str | None:
    """Evaluate the events of one tool call, up to the first that may not run.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events.
    events : Iterable[GateEvent]
        At least one event; a patch has one per file.

    Returns
    -------
    str or None
        The deny reason, or ``None`` if everything may run.
    """
    for event in events:
        reason = deny_reason(await scheduler.evaluate(event))
        if reason is not None:
            return reason
    return None


def record(scheduler: Scheduler, events: Iterable[GateEvent]) -> None:
    """Record finished tool calls in the ledger; call it from a worker thread.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that owns the ledger.
    events : Iterable[GateEvent]
        ``post_action`` events.
    """
    for event in events:
        scheduler.record_post_action(event)


def halted(scheduler: Scheduler, session_id: str) -> str | None:
    """Return why a session may not go on, if a human or the Loop Breaker stopped it.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that owns the session.
    session_id : str
        Prefixed session id.

    Returns
    -------
    str or None
        The reason to show, or ``None``.
    """
    stopped = scheduler.human_stop(session_id)
    if stopped is not None:
        return stopped.reason
    state = scheduler.session_state(session_id)
    if state is None or not state.frozen or scheduler.shadow:
        return None
    return state.frozen_reason or "Session frozen for human review."
