"""Human stops: what is stopped, why, and how that survives a restart (``SPEC.md`` §29.3-§29.5).

Transport-agnostic. ``HaltState`` is an immutable value, so the scheduler can swap it in one
assignment while events are being evaluated; ``HaltStore`` keeps it in ``halt.json``.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Literal

from gate.fsutil import atomic_write

__all__ = [
    "HALT_FILE",
    "HUMAN_STOP_GATE",
    "HUMAN_STOP_RULE",
    "STOP_ALL_REASON",
    "STOP_SESSION_REASON",
    "ControlAction",
    "HaltState",
    "HaltStore",
    "NothingToClearError",
    "StopRecord",
    "sanitize_operator",
    "sanitize_reason",
]

HUMAN_STOP_GATE: Final = "human-stop"
HUMAN_STOP_RULE: Final = "builtin:human-stop"
STOP_ALL_REASON: Final = "GATE human stop: all agent actions are halted until a human resumes them."
STOP_SESSION_REASON: Final = "GATE human stop: this session is frozen until a human unfreezes it."
HALT_FILE: Final = "halt.json"
UNREADABLE_REASON: Final = "the saved halt state could not be read"
UNKNOWN_OPERATOR: Final = "unknown"
_VERSION: Final = 1
_MAX_REASON: Final = 200
_MAX_OPERATOR: Final = 64

ControlAction = Literal["human_stop", "human_resume", "human_unfreeze"]


class NothingToClearError(ValueError):
    """There is no stop or freeze to lift."""


def _one_line(text: str, limit: int) -> str:
    spaced = "".join(char if char.isprintable() else " " for char in text)
    return " ".join(spaced.split())[:limit].rstrip()


def sanitize_reason(text: str) -> str:
    """Reduce an operator's reason to one printable, bounded line.

    Parameters
    ----------
    text : str
        Free text.

    Returns
    -------
    str
        At most 200 characters.

    Raises
    ------
    ValueError
        If nothing printable is left.
    """
    reason = _one_line(text, _MAX_REASON)
    if not reason:
        raise ValueError("the reason must not be empty")
    return reason


def sanitize_operator(text: str) -> str:
    """Reduce a claimed operator name to one printable, bounded line.

    Parameters
    ----------
    text : str
        OS user name.

    Returns
    -------
    str
        At most 64 characters; ``unknown`` if nothing is left.
    """
    return _one_line(text, _MAX_OPERATOR) or UNKNOWN_OPERATOR


@dataclass(frozen=True)
class StopRecord:
    """Who stopped something, when and why.

    Attributes
    ----------
    reason : str
        Sanitized reason.
    operator : str
        Sanitized OS user name (a claim, not an identity).
    since : str
        ISO 8601 time in UTC.
    """

    reason: str
    operator: str
    since: str

    @classmethod
    def now(cls, reason: str, operator: str) -> StopRecord:
        """Return a record of a stop that happens now.

        Parameters
        ----------
        reason : str
            Sanitized reason.
        operator : str
            Sanitized operator.

        Returns
        -------
        StopRecord
            The record.
        """
        return cls(reason, operator, datetime.now(UTC).isoformat())

    @classmethod
    def from_json(cls, data: Any) -> StopRecord:
        """Parse one record of ``halt.json``.

        Parameters
        ----------
        data : Any
            Decoded JSON.

        Returns
        -------
        StopRecord
            The record.

        Raises
        ------
        ValueError
            If it has any other shape.
        """
        keys = ("reason", "operator", "since")
        if not isinstance(data, dict) or set(data) != set(keys):
            raise ValueError("malformed stop record")
        if not all(isinstance(data[key], str) for key in keys):
            raise ValueError("malformed stop record")
        return cls(*(data[key] for key in keys))

    def to_json(self) -> dict[str, str]:
        """Return the record as written to ``halt.json``.

        Returns
        -------
        dict[str, str]
            ``reason``, ``operator`` and ``since``.
        """
        return {"reason": self.reason, "operator": self.operator, "since": self.since}


@dataclass(frozen=True)
class HaltState:
    """Every human stop in force; Loop Breaker freezes are not part of it.

    Attributes
    ----------
    everything : StopRecord or None
        The global stop.
    sessions : Mapping[str, StopRecord]
        Stopped sessions by id (read-only).
    """

    everything: StopRecord | None = None
    sessions: Mapping[str, StopRecord] = field(default_factory=lambda: MappingProxyType({}))

    @property
    def active(self) -> bool:
        """Whether anything is stopped."""
        return self.everything is not None or bool(self.sessions)

    def with_stop(self, session_id: str | None, record: StopRecord) -> HaltState:
        """Return this state plus one stop.

        Parameters
        ----------
        session_id : str or None
            Session to stop; ``None`` for everything.
        record : StopRecord
            The stop.

        Returns
        -------
        HaltState
            The new state.
        """
        if session_id is None:
            return replace(self, everything=record)
        return replace(self, sessions=MappingProxyType({**self.sessions, session_id: record}))

    def without(self, session_id: str | None) -> HaltState:
        """Return this state without one stop (unchanged if there is none).

        Parameters
        ----------
        session_id : str or None
            Session to clear; ``None`` for the global stop.

        Returns
        -------
        HaltState
            The new state.
        """
        if session_id is None:
            return replace(self, everything=None)
        kept = {key: value for key, value in self.sessions.items() if key != session_id}
        return replace(self, sessions=MappingProxyType(kept))


def _parse(raw: str) -> HaltState:
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("version") != _VERSION:
        raise ValueError("unknown halt state version")
    everything, sessions = data["all"], data["sessions"]
    if not isinstance(sessions, dict):
        raise ValueError("malformed sessions")
    return HaltState(
        everything=None if everything is None else StopRecord.from_json(everything),
        sessions=MappingProxyType(
            {key: StopRecord.from_json(value) for key, value in sessions.items()}
        ),
    )


class HaltStore:
    """Keeps a ``HaltState`` in ``<config_dir>/run/halt.json``.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.
    """

    def __init__(self, run_dir: Path) -> None:
        self.path = run_dir / HALT_FILE

    def load(self) -> HaltState:
        """Read the saved state, failing closed.

        Returns
        -------
        HaltState
            Nothing stopped if there is no file; a global stop if it cannot be read or parsed.
        """
        try:
            return _parse(self.path.read_text(encoding="utf-8"))
        except (FileNotFoundError, NotADirectoryError):
            return HaltState()
        except (OSError, ValueError, KeyError, RecursionError):
            return HaltState(everything=StopRecord.now(UNREADABLE_REASON, UNKNOWN_OPERATOR))

    def save(self, state: HaltState) -> None:
        """Write the state atomically with owner-only permissions; delete an empty one.

        Parameters
        ----------
        state : HaltState
            State to keep.

        Raises
        ------
        OSError
            If the file cannot be written or deleted.
        """
        if not state.active:
            self.path.unlink(missing_ok=True)
            return
        everything = state.everything
        document = {
            "version": _VERSION,
            "all": None if everything is None else everything.to_json(),
            "sessions": {key: record.to_json() for key, record in state.sessions.items()},
        }
        atomic_write(self.path, (json.dumps(document, indent=2) + "\n").encode("utf-8"), 0o600)
