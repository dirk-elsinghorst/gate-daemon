"""Local admin routes that stop, resume and unfreeze agents (``SPEC.md`` §29.7).

Every route needs the per-boot bearer token of ``<config_dir>/run/admin.token``. A request without
it is rejected before its body is read, and is logged but never audited, so an agent cannot flood
the hash chain.
"""

from __future__ import annotations

import hmac
import logging
from collections.abc import Callable
from typing import Annotated, Any, Final, Literal, TypeVar

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError, model_validator
from starlette.concurrency import run_in_threadpool

from gate.halt import ControlAction, NothingToClearError, sanitize_reason
from gate.scheduler import AuditReceipt, Scheduler
from gate.telemetry import DecisionTelemetry

__all__ = ["AdminToken", "ClearRequest", "StopRequest", "create_admin_router"]

_LOG: Final = logging.getLogger(__name__)
_SCHEME: Final = b"bearer"
_STOP: Final = "/admin/stop"
_RESUME: Final = "/admin/resume"
_UNFREEZE: Final = "/admin/sessions/{session_id}/unfreeze"

Reason = Annotated[str, AfterValidator(sanitize_reason)]


class AdminToken:
    """Holds this boot's token; without one, every request is rejected."""

    def __init__(self) -> None:
        self._token: bytes | None = None

    def __repr__(self) -> str:
        """Describe the holder without the token."""
        return f"AdminToken(set={self._token is not None})"

    def set(self, token: str | None) -> None:
        """Replace the accepted token.

        Parameters
        ----------
        token : str or None
            The new token; ``None`` rejects everything.
        """
        self._token = None if token is None else token.encode("ascii")

    def accepts(self, header: str | None) -> bool:
        """Return whether an ``Authorization`` header carries the token.

        Parameters
        ----------
        header : str or None
            Header value as Starlette decodes it (``latin-1``).

        Returns
        -------
        bool
            Result of a constant-time comparison.
        """
        scheme, _, presented = (header or "").encode("latin-1", "replace").partition(b" ")
        if self._token is None or scheme.lower() != _SCHEME or not presented:
            return False
        return hmac.compare_digest(presented, self._token)


class ClearRequest(BaseModel):
    """Body of ``/admin/resume`` and ``/admin/sessions/{session_id}/unfreeze``."""

    model_config = ConfigDict(extra="forbid", strict=True)

    reason: Reason
    operator: str


class StopRequest(ClearRequest):
    """Body of ``/admin/stop``."""

    scope: Literal["all", "session"]
    session_id: Annotated[str, Field(min_length=1)] | None = None

    @model_validator(mode="after")
    def _check_scope(self) -> StopRequest:
        if (self.scope == "session") != (self.session_id is not None):
            raise ValueError("session_id goes with scope 'session', and only with it")
        return self


_Body = TypeVar("_Body", bound=ClearRequest)


def create_admin_router(
    scheduler: Scheduler, token: AdminToken, *, telemetry: DecisionTelemetry | None = None
) -> APIRouter:
    """Build the router of the admin control plane.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler whose agents are controlled.
    token : AdminToken
        Holder of the accepted token.
    telemetry : DecisionTelemetry or None
        Receives a security record per rejected request.

    Returns
    -------
    APIRouter
        Router with the three ``POST /admin/...`` routes.
    """
    router = APIRouter(tags=["admin"])

    async def handle(
        request: Request,
        route: str,
        model: type[_Body],
        action: ControlAction,
        session_of: Callable[[_Body], str | None],
        run: Callable[[_Body], AuditReceipt | None],
    ) -> JSONResponse:
        if not token.accepts(request.headers.get("authorization")):
            _LOG.warning("admin request rejected: route=%s", route)
            if telemetry is not None:
                telemetry.record_auth_failure(route)
            challenge = {"WWW-Authenticate": "Bearer"}
            return JSONResponse({"error": "unauthorized"}, status_code=401, headers=challenge)
        try:
            body = model.model_validate_json(await request.body())
        except ValidationError:
            return JSONResponse({"error": "invalid request"}, status_code=422)
        try:
            receipt = await run_in_threadpool(run, body)
        except NothingToClearError as exc:
            return JSONResponse({"error": str(exc)}, status_code=409)
        except Exception as exc:  # fail closed: whatever was stopped still is
            _LOG.error("admin: %s failed (%s)", action, type(exc).__name__)
            return JSONResponse({"error": "not recorded; nothing was lifted"}, status_code=500)
        return JSONResponse(_answer(scheduler, action, session_of(body), receipt))

    @router.post(_STOP)
    async def stop(request: Request) -> JSONResponse:
        """Stop every agent, or one session."""

        def run(body: StopRequest) -> AuditReceipt | None:
            if body.session_id is None:
                return scheduler.stop_all(reason=body.reason, operator=body.operator)
            return scheduler.stop_session(
                body.session_id, reason=body.reason, operator=body.operator
            )

        return await handle(
            request, _STOP, StopRequest, "human_stop", lambda body: body.session_id, run
        )

    @router.post(_RESUME)
    async def resume(request: Request) -> JSONResponse:
        """Lift the global stop."""

        def run(body: ClearRequest) -> AuditReceipt | None:
            return scheduler.resume(reason=body.reason, operator=body.operator)

        return await handle(request, _RESUME, ClearRequest, "human_resume", lambda body: None, run)

    @router.post("/admin/sessions/{session_id:path}/unfreeze")
    async def unfreeze(session_id: str, request: Request) -> JSONResponse:
        """Unfreeze one session."""

        def run(body: ClearRequest) -> AuditReceipt | None:
            return scheduler.unfreeze_session(
                session_id, reason=body.reason, operator=body.operator
            )

        return await handle(
            request, _UNFREEZE, ClearRequest, "human_unfreeze", lambda body: session_id, run
        )

    return router


def _answer(
    scheduler: Scheduler,
    action: ControlAction,
    session_id: str | None,
    receipt: AuditReceipt | None,
) -> dict[str, Any]:
    written = None
    if receipt is not None:
        written = {"seq": receipt.seq, "entry_digest": receipt.entry_digest}
    return {
        "action": action,
        "scope": "all" if session_id is None else "session",
        "session_id": session_id,
        "frozen_sessions": scheduler.session_counts().frozen,
        "persisted": scheduler.halt_saved,
        "receipt": written,
    }
