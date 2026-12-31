"""Gemini CLI hook adapter (``BeforeTool`` / ``AfterTool`` / ``BeforeAgent``, ``SPEC.md`` §18.4).

Gemini CLI runs command hooks that pipe the hook's JSON input to the daemon (e.g. with ``curl``).
``BeforeTool`` becomes a ``pre_action`` event; ``AfterTool`` records the post-action ledger entry.
``BeforeTool`` has no native ``ask`` decision, so ``ASK`` fails closed as an opaque ``deny``.
``BeforeAgent`` admits each typed prompt into node 0 and always allows it (``SPEC.md`` §20.3).
"""

from __future__ import annotations

from typing import Any, Final

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from gate.models import GateEvent, GateVerdict, HookStage
from gate.scheduler import Scheduler

__all__ = [
    "ASK_DENY_REASON",
    "DEFAULT_SESSION",
    "GEMINI_ACTOR",
    "GeminiHookInput",
    "GeminiPromptInput",
    "OPAQUE_DENY_REASON",
    "create_gemini_router",
    "to_before_tool_response",
    "to_gate_event",
]

GEMINI_ACTOR: Final = "gemini-cli"
DEFAULT_SESSION: Final = "gemini-cli:default"
OPAQUE_DENY_REASON: Final = "Action blocked by GATE security policy."
ASK_DENY_REASON: Final = "Action requires human approval and was blocked by GATE security policy."


class GeminiHookInput(BaseModel):
    """Subset of the Gemini CLI hook input consumed by GATE."""

    model_config = ConfigDict(extra="allow")

    tool_name: str
    tool_input: dict[str, Any] = Field(default_factory=dict)
    session_id: str | None = None
    hook_event_name: str | None = None
    mcp_context: Any = None
    cwd: str | None = None
    tool_response: Any = None


class GeminiPromptInput(BaseModel):
    """Subset of the Gemini CLI ``BeforeAgent`` hook input consumed by GATE."""

    model_config = ConfigDict(extra="allow")

    session_id: str | None = None
    prompt: Any = None
    hook_event_name: str | None = None


def to_gate_event(hook: GeminiHookInput, stage: HookStage) -> GateEvent:
    """Normalize a Gemini CLI hook payload into a ``GateEvent``.

    Parameters
    ----------
    hook : GeminiHookInput
        Parsed hook payload.
    stage : HookStage
        ``pre_action`` for ``BeforeTool``, ``post_action`` for ``AfterTool``.

    Returns
    -------
    GateEvent
        Normalized event; harness context goes to ``scoped_context`` (never seen by BLIND
        units) and ``tool_response`` to the in-memory ``result`` (``post_action`` only).
    """
    return GateEvent(
        session_id=hook.session_id or DEFAULT_SESSION,
        hook_stage=stage,
        actor=GEMINI_ACTOR,
        action=hook.tool_name,
        payload=dict(hook.tool_input),
        scoped_context={"cwd": hook.cwd, "mcp_context": hook.mcp_context},
        result=hook.tool_response if stage == "post_action" else None,
    )


def to_before_tool_response(verdict: GateVerdict) -> dict[str, Any]:
    """Map a verdict to the Gemini CLI ``BeforeTool`` hook response.

    Parameters
    ----------
    verdict : GateVerdict
        Final scheduler verdict.

    Returns
    -------
    dict[str, Any]
        ``allow``; an opaque ``deny`` for ``DENY`` and ``ASK``; ``deny`` with
        ``continue: false`` and the Loop Breaker message on ``ESCALATE``. A shadowed verdict
        (``SPEC.md`` §21.1) answers ``allow``.
    """
    if verdict.decision == "ALLOW" or verdict.shadow:
        return {"decision": "allow"}
    if verdict.decision == "ESCALATE":
        return {"decision": "deny", "continue": False, "reason": verdict.reason}
    if verdict.decision == "ASK":
        return {"decision": "deny", "reason": ASK_DENY_REASON}
    return {"decision": "deny", "reason": OPAQUE_DENY_REASON}


def create_gemini_router(scheduler: Scheduler) -> APIRouter:
    """Build the FastAPI router serving Gemini CLI hooks.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.

    Returns
    -------
    APIRouter
        Router exposing ``/hook/gemini/before-tool``, ``/hook/gemini/after-tool`` and
        ``/hook/gemini/before-agent``.
    """
    router = APIRouter(prefix="/hook/gemini", tags=["gemini-cli"])

    @router.post("/before-tool")
    async def before_tool(hook: GeminiHookInput) -> dict[str, Any]:
        """Evaluate a ``BeforeTool`` hook and return the decision."""
        verdict = await scheduler.evaluate(to_gate_event(hook, "pre_action"))
        return to_before_tool_response(verdict)

    @router.post("/after-tool")
    def after_tool(hook: GeminiHookInput) -> dict[str, Any]:
        """Record an ``AfterTool`` hook in the metadata-only provenance ledger.

        Declared synchronously so FastAPI runs it in a worker thread: ``result`` probes may
        spawn subprocesses or call PIPs.
        """
        event = to_gate_event(hook, "post_action")
        scheduler.record_post_action(event)
        stopped = scheduler.human_stop(event.session_id)
        if stopped is not None:  # end the turn (SPEC.md §29.3)
            return {"decision": "allow", "continue": False, "reason": stopped.reason}
        return {"decision": "allow"}

    @router.post("/before-agent")
    def before_agent(hook: GeminiPromptInput) -> dict[str, Any]:
        """Admit a ``BeforeAgent`` prompt turn; the prompt always proceeds."""
        prompt = hook.prompt if isinstance(hook.prompt, str) else None
        scheduler.admit_prompt_turn(hook.session_id or DEFAULT_SESSION, prompt)
        return {"decision": "allow"}

    return router
