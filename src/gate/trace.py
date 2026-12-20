"""Bounded, metadata-only live decision trace (``SPEC.md`` §21.5).

``TraceBuffer`` keeps the most recent decision records in memory and fans new ones out to
stream subscribers. A record holds only metadata: a keyed hash of the session id, the action
name, the verdict fields, latency, session label names and node-summary ``arg_lineage``. It
never holds a reason, payload value, prompt, URL, command, result, digest or raw session id.
"""

from __future__ import annotations

import asyncio
from collections import deque
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any, Final

from gate.audit import hmac_hex
from gate.models import GateVerdict

__all__ = ["DEFAULT_TRACE_CAPACITY", "TraceBuffer"]

DEFAULT_TRACE_CAPACITY: Final = 200
SESSION_HASH_CHARS: Final = 16
_QUEUE_LIMIT: Final = 1000


class TraceBuffer:
    """In-memory ring of metadata-only decision records with async fan-out.

    Parameters
    ----------
    capacity : int
        Maximum number of records kept (oldest dropped first).
    hmac_key : bytes
        Key of the ``session_id_hash`` (the audit HMAC key, ``SPEC.md`` §19.1).

    Raises
    ------
    ValueError
        If ``capacity < 1``.
    """

    def __init__(self, capacity: int = DEFAULT_TRACE_CAPACITY, *, hmac_key: bytes) -> None:
        if capacity < 1:
            raise ValueError("trace capacity must be >= 1")
        self._records: deque[dict[str, Any]] = deque(maxlen=capacity)
        self._key = hmac_key
        self._subscribers: set[asyncio.Queue[dict[str, Any]]] = set()

    def __repr__(self) -> str:
        """Describe the buffer without its key."""
        return f"TraceBuffer(capacity={self._records.maxlen}, size={len(self._records)})"

    def session_hash(self, session_id: str) -> str:
        """Return the keyed, truncated hash that stands in for a session id.

        Parameters
        ----------
        session_id : str
            Raw session id (never stored).

        Returns
        -------
        str
            First 16 hex characters of ``HMAC-SHA256(key, session_id)``.
        """
        return hmac_hex(self._key, session_id.encode("utf-8"))[:SESSION_HASH_CHARS]

    def record(
        self,
        *,
        session_id: str,
        action: str,
        verdict: GateVerdict,
        duration_ms: float,
        labels: Sequence[str],
        arg_lineage: Mapping[str, Sequence[str]],
    ) -> dict[str, Any]:
        """Build a metadata-only record for one decision and append it.

        Parameters
        ----------
        session_id : str
            Raw session id; only its keyed hash is stored.
        action : str
            Tool or action name.
        verdict : GateVerdict
            Final verdict (its reason is never stored).
        duration_ms : float
            Wall time of the evaluation.
        labels : Sequence[str]
            Session label names.
        arg_lineage : Mapping[str, Sequence[str]]
            Node summaries per top-level payload key.

        Returns
        -------
        dict[str, Any]
            The appended record.
        """
        entry: dict[str, Any] = {
            "ts": datetime.now(UTC).isoformat(),
            "session_id_hash": self.session_hash(session_id),
            "action": action,
            "decision": verdict.decision,
            "shadow": verdict.shadow,
            "stage": verdict.stage,
            "rule_id": verdict.rule_id,
            "duration_ms": float(duration_ms),
            "labels": sorted(labels),
            "arg_lineage": {key: list(nodes) for key, nodes in arg_lineage.items()},
        }
        self.append(entry)
        return entry

    def append(self, record: dict[str, Any]) -> None:
        """Append a record and notify stream subscribers (dropping for a full subscriber).

        Parameters
        ----------
        record : dict[str, Any]
            Metadata-only record.
        """
        self._records.append(record)
        for queue in tuple(self._subscribers):
            try:
                queue.put_nowait(record)
            except asyncio.QueueFull:  # a slow reader misses records, never blocks decisions
                continue

    def recent(self, limit: int) -> list[dict[str, Any]]:
        """Return up to ``limit`` most recent records, oldest first.

        Parameters
        ----------
        limit : int
            Maximum number of records.

        Returns
        -------
        list[dict[str, Any]]
            Shallow copies of the records.
        """
        if limit < 1:
            return []
        return [dict(record) for record in list(self._records)[-limit:]]

    def subscribe(self) -> asyncio.Queue[dict[str, Any]]:
        """Register a stream subscriber.

        Returns
        -------
        asyncio.Queue[dict[str, Any]]
            Queue receiving every record appended from now on.
        """
        queue: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=_QUEUE_LIMIT)
        self._subscribers.add(queue)
        return queue

    def unsubscribe(self, queue: asyncio.Queue[dict[str, Any]]) -> None:
        """Remove a stream subscriber.

        Parameters
        ----------
        queue : asyncio.Queue[dict[str, Any]]
            Queue returned by ``subscribe``.
        """
        self._subscribers.discard(queue)
