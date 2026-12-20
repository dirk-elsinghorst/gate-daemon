"""HTTP external-authorization adapter for gateways (``POST /ext-authz``, ``SPEC.md`` §18.2).

A gateway such as ``agentgateway`` calls this endpoint before forwarding an MCP request. Only
``ALLOW`` answers ``200``; every other decision (and every malformed request) answers ``403``
with ``X-Gate-Decision`` / ``X-Gate-Rule-Id`` headers and a fixed opaque body, so neither the
gateway's client nor the agent learns policy text or sees its own payload echoed back.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any, Final

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from gate.models import GateEvent, GateVerdict
from gate.scheduler import Scheduler
from gate.telemetry import DecisionTelemetry, trace_context

__all__ = [
    "DEFAULT_SESSION",
    "EXT_AUTHZ_ACTOR",
    "INVALID_REQUEST_RULE",
    "OPAQUE_DENY_BODY",
    "LIFECYCLE_METHODS",
    "SESSION_HEADER",
    "create_ext_authz_router",
    "is_lifecycle_request",
    "to_gate_event",
]

EXT_AUTHZ_ACTOR: Final = "ext-authz"
DEFAULT_SESSION: Final = "ext-authz:default"
SESSION_HEADER: Final = "X-Gate-Session-Id"
MCP_SESSION_HEADER: Final = "Mcp-Session-Id"
INVALID_REQUEST_RULE: Final = "ext-authz:invalid-request"
OPAQUE_DENY_BODY: Final = {"error": "Action blocked by GATE security policy."}
_TOOLS_CALL: Final = "tools/call"
#: MCP lifecycle and discovery methods: allowed without evaluation (``SPEC.md`` §18.2).
LIFECYCLE_METHODS: Final = frozenset(
    {
        "initialize",
        "ping",
        "tools/list",
        "prompts/list",
        "resources/list",
        "resources/templates/list",
    }
)


def is_lifecycle_request(body: Any) -> bool:
    """Return whether ``body`` is an MCP lifecycle / discovery JSON-RPC request.

    Parameters
    ----------
    body : Any
        Decoded JSON body.

    Returns
    -------
    bool
        ``True`` for ``initialize``, ``ping``, ``notifications/*`` and the ``*/list`` methods.
    """
    if not isinstance(body, Mapping):
        return False
    method = body.get("method")
    return isinstance(method, str) and (
        method in LIFECYCLE_METHODS or method.startswith("notifications/")
    )


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _action_and_payload(body: Mapping[str, Any]) -> tuple[str, Mapping[str, Any]]:
    """Return the tool name and arguments of a tool-call or MCP JSON-RPC body."""
    method = body.get("method")
    if "jsonrpc" in body or method is not None:
        if _text(method) is None:
            raise ValueError("JSON-RPC request has no method")
        params = body.get("params", {})
        if not isinstance(params, Mapping):
            raise ValueError("JSON-RPC params must be an object")
        if method != _TOOLS_CALL:
            return str(method), {}
        name, arguments = params.get("name"), params.get("arguments", {})
    else:
        name = body.get("tool_name")
        arguments = body.get("arguments", body.get("tool_input", {}))
    tool = _text(name)
    if tool is None:
        raise ValueError("request names no tool")
    if not isinstance(arguments, Mapping):
        raise ValueError("tool arguments must be an object")
    return tool, arguments


def to_gate_event(body: Any, headers: Mapping[str, str]) -> GateEvent:
    """Normalize an ``extAuthz`` request into a ``pre_action`` ``GateEvent``.

    Parameters
    ----------
    body : Any
        Decoded JSON body: a tool call or an MCP JSON-RPC request.
    headers : Mapping[str, str]
        Request headers (case-insensitive lookup recommended).

    Returns
    -------
    GateEvent
        Normalized event.

    Raises
    ------
    ValueError
        If the body is not an object, names no tool, or has non-object arguments.
    """
    if not isinstance(body, Mapping):
        raise ValueError("request body must be a JSON object")
    action, payload = _action_and_payload(body)
    session_id = (
        _text(body.get("session_id"))
        or _text(headers.get(SESSION_HEADER))
        or _text(headers.get(MCP_SESSION_HEADER))
        or DEFAULT_SESSION
    )
    return GateEvent(
        session_id=session_id,
        hook_stage="pre_action",
        actor=_text(body.get("agent")) or EXT_AUTHZ_ACTOR,
        action=action,
        payload=dict(payload),
    )


def _response(decision: str, rule_id: str | None) -> JSONResponse:
    if decision == "ALLOW":
        return JSONResponse({"decision": "ALLOW"}, headers={"X-Gate-Decision": "ALLOW"})
    headers = {"X-Gate-Decision": decision}
    if rule_id:
        headers["X-Gate-Rule-Id"] = rule_id
    return JSONResponse(dict(OPAQUE_DENY_BODY), status_code=403, headers=headers)


def to_http_response(verdict: GateVerdict) -> JSONResponse:
    """Map a verdict to the ``extAuthz`` HTTP response (``200`` only for ``ALLOW``).

    Parameters
    ----------
    verdict : GateVerdict
        Final scheduler verdict.

    Returns
    -------
    JSONResponse
        ``200`` with ``{"decision": "ALLOW"}``, or ``403`` with the opaque body. A shadowed
        verdict (``SPEC.md`` §21.1) answers ``200`` with ``X-Gate-Shadow: true``,
        ``X-Gate-Shadow-Decision`` and, when set, ``X-Gate-Rule-Id``.
    """
    if verdict.shadow:
        headers = {
            "X-Gate-Decision": "ALLOW",
            "X-Gate-Shadow": "true",
            "X-Gate-Shadow-Decision": verdict.decision,
        }
        if verdict.rule_id:
            headers["X-Gate-Rule-Id"] = verdict.rule_id
        return JSONResponse({"decision": "ALLOW"}, headers=headers)
    return _response(verdict.decision, verdict.rule_id)


def create_ext_authz_router(
    scheduler: Scheduler, *, telemetry: DecisionTelemetry | None = None
) -> APIRouter:
    """Build the FastAPI router serving ``POST /ext-authz``.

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
        Router exposing ``POST /ext-authz``.
    """
    router = APIRouter(tags=["ext-authz"])

    @router.post("/ext-authz")
    async def ext_authz(request: Request) -> JSONResponse:
        """Authorize one gateway request; anything but ``ALLOW`` is an opaque ``403``."""
        try:
            body = json.loads(await request.body())
            if is_lifecycle_request(body):  # never evaluated: no session, no Loop Breaker
                return _response("ALLOW", None)
            event = to_gate_event(body, request.headers)
        except (ValueError, RecursionError):  # bad JSON or shape: fail closed, unevaluated
            return _response("DENY", INVALID_REQUEST_RULE)
        with trace_context(telemetry, request.headers):
            return to_http_response(await scheduler.evaluate(event))

    return router
