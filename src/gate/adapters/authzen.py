"""OpenID AuthZEN 1.0 Access Evaluation adapter (``POST /access/v1/evaluation``).

v0.2 request mapping: ``subject.id`` -> ``actor``, ``action.name`` -> ``action``,
``resource.properties`` -> ``payload``, ``context.session_id`` -> ``session_id``; the remaining
``context`` becomes ``scoped_context``.

v0.3.0 (``SPEC.md`` §18.1) also accepts COAZ-MCP shapes: ``action.name = "tools/call"`` with the
tool in ``resource.id``, arguments in ``context.arguments`` or ``resource.properties.arguments``,
the session in ``subject.properties.session_id`` and the client in ``context.agent``. ``ASK`` and
``ESCALATE`` responses carry ``context.obligations``.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from fastapi import APIRouter, Request
from pydantic import BaseModel, ConfigDict, Field

from gate.models import GateEvent, GateVerdict
from gate.scheduler import Scheduler
from gate.telemetry import DecisionTelemetry, trace_context

MCP_TOOLS_CALL: Final = "tools/call"
INVALID_REQUEST_RULE: Final = "authzen:invalid-request"
_SCALARS: Final = (str, int, float, bool, type(None))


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


def _non_empty(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _payload(request: AuthZenEvaluationRequest) -> dict[str, Any]:
    properties = request.resource.properties
    arguments = next(
        (
            candidate
            for candidate in (request.context.get("arguments"), properties.get("arguments"))
            if isinstance(candidate, Mapping)
        ),
        None,
    )
    if arguments is None:
        return dict(properties)
    payload = dict(arguments)
    for key, value in properties.items():
        if key != "arguments" and key not in payload and isinstance(value, _SCALARS):
            payload[key] = value
    return payload


def to_gate_event(request: AuthZenEvaluationRequest) -> GateEvent:
    """Normalize an AuthZEN evaluation request into a ``GateEvent`` (``SPEC.md`` §18.1).

    Parameters
    ----------
    request : AuthZenEvaluationRequest
        Parsed request (v0.2 or COAZ-MCP shape).

    Returns
    -------
    GateEvent
        Normalized ``pre_action`` event.

    Raises
    ------
    ValueError
        If a ``tools/call`` request names no tool in ``resource.id``.
    """
    session_id = (
        _non_empty(request.context.get("session_id"))
        or _non_empty(request.subject.properties.get("session_id"))
        or f"authzen:{request.subject.type}:{request.subject.id}"
    )
    action = request.action.name
    if action == MCP_TOOLS_CALL:
        action = request.resource.id
        if not action:
            raise ValueError("tools/call request names no tool in resource.id")
    scoped = {k: v for k, v in request.context.items() if k not in ("session_id", "arguments")}
    return GateEvent(
        session_id=session_id,
        hook_stage="pre_action",
        actor=_non_empty(request.context.get("agent")) or request.subject.id,
        action=action,
        payload=_payload(request),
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
        request to human approval. ``ASK`` and ``ESCALATE`` add structured
        ``context.obligations`` (``step_up`` / ``terminate_session``, ``SPEC.md`` §18.1).
        ``context.shadow`` is always present; a shadowed verdict (``SPEC.md`` §21.1) answers
        ``decision: true`` with ``ask: false``, no obligations and the true ``verdict``.
    """
    if verdict.shadow:
        return {
            "decision": True,
            "context": {
                "gate": verdict.gate_name,
                "stage": verdict.stage,
                "reason": verdict.reason,
                "policy_version": verdict.policy_version,
                "verdict": verdict.decision,
                "ask": False,
                "rule_id": verdict.rule_id,
                "shadow": True,
            },
        }
    context: dict[str, Any] = {
        "gate": verdict.gate_name,
        "stage": verdict.stage,
        "reason": verdict.reason,
        "policy_version": verdict.policy_version,
        "verdict": verdict.decision,
        "ask": verdict.decision == "ASK",
        "rule_id": verdict.rule_id,
        "shadow": False,
    }
    obligation = {"ASK": "step_up", "ESCALATE": "terminate_session"}.get(verdict.decision)
    if obligation is not None:
        context["obligations"] = [
            {"type": obligation, "fulfillment": "required", "reason": verdict.reason}
        ]
    return {"decision": verdict.decision == "ALLOW", "context": context}


def _invalid_request(policy_version: str) -> GateVerdict:
    return GateVerdict(
        gate_name="authzen",
        decision="DENY",
        stage="deterministic",
        reason="Invalid AuthZEN request: tools/call names no tool; failing closed.",
        policy_version=policy_version,
        rule_id=INVALID_REQUEST_RULE,
    )


def create_authzen_router(
    scheduler: Scheduler, *, telemetry: DecisionTelemetry | None = None
) -> APIRouter:
    """Build the FastAPI router serving the AuthZEN evaluation endpoint.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.
    telemetry : DecisionTelemetry or None
        Decision recorder; when enabled, W3C ``traceparent`` / ``tracestate`` headers make
        each ``gate.decision`` span a child of the caller's span (``SPEC.md`` §19.6).

    Returns
    -------
    APIRouter
        Router exposing ``POST /access/v1/evaluation``.
    """
    router = APIRouter(tags=["authzen"])

    @router.post("/access/v1/evaluation")
    async def evaluation(
        request: AuthZenEvaluationRequest, http_request: Request
    ) -> dict[str, Any]:
        """Evaluate an AuthZEN access request."""
        try:
            event = to_gate_event(request)
        except ValueError:  # fail closed without evaluating (no Loop Breaker count)
            return to_evaluation_response(_invalid_request(scheduler.policy_version))
        with trace_context(telemetry, http_request.headers):
            verdict = await scheduler.evaluate(event)
        return to_evaluation_response(verdict)

    return router
