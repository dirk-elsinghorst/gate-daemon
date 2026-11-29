"""OpenID AuthZEN 1.0 Access Evaluation adapter (``POST /access/v1/evaluation``).

Request mapping: ``subject.id`` -> ``actor``, ``action.name`` -> ``action``,
``resource.properties`` -> ``payload``, ``context.session_id`` -> ``session_id``;
the remaining ``context`` becomes ``scoped_context``.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from gate.models import GateEvent, GateVerdict
from gate.scheduler import Scheduler


class AuthZenEntity(BaseModel):
    """AuthZEN ``subject`` or ``resource`` entity."""

    model_config = ConfigDict(extra="allow")

    type: str
    id: str
    properties: dict[str, Any] = Field(default_factory=dict)


class AuthZenAction(BaseModel):
    """AuthZEN ``action``."""

    model_config = ConfigDict(extra="allow")

    name: str
    properties: dict[str, Any] = Field(default_factory=dict)


class AuthZenEvaluationRequest(BaseModel):
    """AuthZEN 1.0 Access Evaluation request."""

    subject: AuthZenEntity
    action: AuthZenAction
    resource: AuthZenEntity
    context: dict[str, Any] = Field(default_factory=dict)


def to_gate_event(request: AuthZenEvaluationRequest) -> GateEvent:
    """Normalize an AuthZEN evaluation request into a ``GateEvent``.

    Parameters
    ----------
    request : AuthZenEvaluationRequest
        Parsed request.

    Returns
    -------
    GateEvent
        Normalized ``pre_action`` event.
    """
    session_id = request.context.get("session_id")
    if not isinstance(session_id, str) or not session_id:
        session_id = f"authzen:{request.subject.type}:{request.subject.id}"
    scoped = {k: v for k, v in request.context.items() if k != "session_id"}
    return GateEvent(
        session_id=session_id,
        hook_stage="pre_action",
        actor=request.subject.id,
        action=request.action.name,
        payload=dict(request.resource.properties),
        scoped_context=scoped or None,
    )


def to_evaluation_response(verdict: GateVerdict) -> dict[str, Any]:
    """Map a verdict to an AuthZEN evaluation response.

    Parameters
    ----------
    verdict : GateVerdict
        Final scheduler verdict.

    Returns
    -------
    dict[str, Any]
        ``{"decision": bool, "context": {...}}``; only ``ALLOW`` is ``true``.
        ``ASK`` maps to ``decision: false`` with ``context.ask = true`` so
        standard clients fail closed while GATE-aware clients can route the
        request to human approval.
    """
    return {
        "decision": verdict.decision == "ALLOW",
        "context": {
            "gate": verdict.gate_name,
            "stage": verdict.stage,
            "reason": verdict.reason,
            "policy_version": verdict.policy_version,
            "verdict": verdict.decision,
            "ask": verdict.decision == "ASK",
            "rule_id": verdict.rule_id,
        },
    }


def create_authzen_router(scheduler: Scheduler) -> APIRouter:
    """Build the FastAPI router serving the AuthZEN evaluation endpoint.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.

    Returns
    -------
    APIRouter
        Router exposing ``POST /access/v1/evaluation``.
    """
    router = APIRouter(tags=["authzen"])

    @router.post("/access/v1/evaluation")
    async def evaluation(request: AuthZenEvaluationRequest) -> dict[str, Any]:
        """Evaluate an AuthZEN access request."""
        verdict = await scheduler.evaluate(to_gate_event(request))
        return to_evaluation_response(verdict)

    return router
