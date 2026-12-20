"""Read-only HTTP routes of the live metadata-only decision trace (``SPEC.md`` §21.5).

``GET /trace/recent`` returns the most recent records as JSON; ``GET /trace/stream`` replays
them as Server-Sent Events and, with ``follow=true``, streams new ones with a keepalive
comment every 15 seconds. Records hold metadata only (see ``gate.trace``).
"""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Annotated, Any, Final

from fastapi import APIRouter, Query
from fastapi.responses import StreamingResponse

from gate.trace import DEFAULT_TRACE_CAPACITY, TraceBuffer

__all__ = ["KEEPALIVE_S", "create_trace_router"]

KEEPALIVE_S: Final = 15.0
_DEFAULT_LIMIT: Final = 50

Limit = Annotated[int, Query(ge=1, le=DEFAULT_TRACE_CAPACITY)]


def _sse(record: dict[str, Any]) -> str:
    data = json.dumps(record, sort_keys=True, separators=(",", ":"))
    return f"event: decision\ndata: {data}\n\n"


def create_trace_router(trace: TraceBuffer, *, keepalive_s: float = KEEPALIVE_S) -> APIRouter:
    """Build the router serving ``/trace/recent`` and ``/trace/stream``.

    Parameters
    ----------
    trace : TraceBuffer
        The daemon's decision trace.
    keepalive_s : float
        Interval of ``: keepalive`` comments while following the stream.

    Returns
    -------
    APIRouter
        Router with the two read-only routes.
    """
    router = APIRouter()

    @router.get("/trace/recent")
    async def recent(limit: Limit = _DEFAULT_LIMIT) -> list[dict[str, Any]]:
        return trace.recent(limit)

    @router.get("/trace/stream")
    async def stream(limit: Limit = _DEFAULT_LIMIT, follow: bool = True) -> StreamingResponse:
        queue = trace.subscribe() if follow else None
        replay = trace.recent(limit)

        async def events() -> AsyncIterator[str]:
            try:
                for record in replay:
                    yield _sse(record)
                if queue is None:
                    return
                while True:
                    try:
                        record = await asyncio.wait_for(queue.get(), timeout=keepalive_s)
                    except TimeoutError:
                        yield ": keepalive\n\n"
                        continue
                    yield _sse(record)
            finally:
                if queue is not None:
                    trace.unsubscribe(queue)

        return StreamingResponse(
            events(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache"},
        )

    return router
