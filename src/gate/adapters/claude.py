"""Claude Code lifecycle hook adapter (``PreToolUse`` / ``PostToolUse`` / ``UserPromptSubmit``).

Translates Claude Code hook payloads into transport-agnostic ``GateEvent``
objects and maps ``GateVerdict`` decisions back to Claude Code hook responses.
``allow_mode`` controls the ``ALLOW`` mapping: ``passthrough`` (default) answers
``{}`` so Claude Code's own permission flow still applies, ``auto_approve``
answers ``permissionDecision: "allow"``. Every ``DENY`` carries the fixed
``OPAQUE_DENY_REASON`` so the agent cannot probe which file, probe, or rule
fired; the full reason stays in ``audit.jsonl`` and the daemon log
(``SPEC.md`` §9.2). ``UserPromptSubmit`` admits each typed prompt into node 0 of the
provenance DAG and always lets the prompt proceed (``SPEC.md`` §20.3).
"""

from __future__ import annotations

import json
from typing import Any, Final, Literal

from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field

from gate.models import GateEvent, GateVerdict, HookStage
from gate.scheduler import PostActionResult, Scheduler

CLAUDE_ACTOR: Final = "claude-code"
ALLOW_MODES: Final = ("passthrough", "auto_approve")
AllowMode = Literal["passthrough", "auto_approve"]
OPAQUE_DENY_REASON: Final = "Action blocked by GATE security policy."


class ClaudeHookInput(BaseModel):
    """Subset of the Claude Code hook input consumed by GATE."""

    model_config = ConfigDict(extra="allow")

    session_id: str
    tool_name: str
    tool_input: dict[str, Any] = Field(default_factory=dict)
    hook_event_name: str | None = None
    cwd: str | None = None
    permission_mode: str | None = None
    tool_response: Any = None


class ClaudePromptInput(BaseModel):
    """Subset of the Claude Code ``UserPromptSubmit`` hook input consumed by GATE."""

    model_config = ConfigDict(extra="allow")

    session_id: str
    prompt: Any = None
    hook_event_name: str | None = None


def to_gate_event(hook: ClaudeHookInput, stage: HookStage) -> GateEvent:
    """Normalize a Claude Code hook payload into a ``GateEvent``.

    ``tool_input`` becomes the payload. ``tool_response`` becomes the
    in-memory ``result`` (``post_action`` only), which only deterministic probes
    read and which is never persisted. Harness context goes into
    ``scoped_context``, which BLIND units never see.

    Parameters
    ----------
    hook : ClaudeHookInput
        Parsed hook payload.
    stage : HookStage
        Transport-agnostic lifecycle stage.

    Returns
    -------
    GateEvent
        Normalized event.
    """
    return GateEvent(
        session_id=hook.session_id,
        hook_stage=stage,
        actor=CLAUDE_ACTOR,
        action=hook.tool_name,
        payload=dict(hook.tool_input),
        scoped_context={"cwd": hook.cwd, "permission_mode": hook.permission_mode},
        result=hook.tool_response if stage == "post_action" else None,
    )


def to_pre_tool_response(
    verdict: GateVerdict, *, allow_mode: AllowMode = "passthrough"
) -> dict[str, Any]:
    """Map a verdict to the Claude Code ``PreToolUse`` hook response.

    Parameters
    ----------
    verdict : GateVerdict
        Final scheduler verdict.
    allow_mode : AllowMode
        ``ALLOW`` mapping: ``{}`` for ``passthrough``, an explicit ``allow``
        for ``auto_approve``.

    Returns
    -------
    dict[str, Any]
        ``deny`` (with the opaque ``OPAQUE_DENY_REASON``) or ``ask`` (with
        ``verdict.reason``), the ``ALLOW`` mapping, or ``continue: false`` on
        ``ESCALATE``. A shadowed verdict (``SPEC.md`` §21.1) answers ``{}`` (passthrough),
        whatever ``allow_mode`` says.
    """
    if verdict.shadow:
        return {}
    if verdict.decision == "ESCALATE":
        return {"continue": False, "stopReason": verdict.reason}
    if verdict.decision == "ALLOW":
        if allow_mode == "passthrough":
            return {}
        return {
            "hookSpecificOutput": {"hookEventName": "PreToolUse", "permissionDecision": "allow"}
        }
    if verdict.decision == "ASK":
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "ask",
                "permissionDecisionReason": verdict.reason,
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": OPAQUE_DENY_REASON,
        }
    }


def to_post_tool_response(result: PostActionResult) -> dict[str, Any]:
    """Map a ``post_action`` result to a Claude Code ``PostToolUse`` hook response.

    Only an output the ``output_sanitizer`` changed is returned, as
    ``hookSpecificOutput.updatedToolOutput`` in the tool's own output shape; otherwise the
    response is ``{}`` and Claude Code delivers the original output.

    Parameters
    ----------
    result : PostActionResult
        The scheduler's result.

    Returns
    -------
    dict[str, Any]
        Hook response.
    """
    if not result.replaced:
        return {}
    return {
        "hookSpecificOutput": {
            "hookEventName": "PostToolUse",
            "updatedToolOutput": result.output,
        }
    }


def _output_codec(response: Any) -> tuple[str | None, Any]:
    """Return the sanitizer text of ``tool_response`` and how to restore its shape.

    A string is reviewed as is. A JSON object or array is reviewed as JSON text and decoded
    back; a reply that changes its type, an object's keys or an array's length raises, so
    the scheduler keeps the raw output.
    """
    if response is None or isinstance(response, str):
        return response, None
    if not isinstance(response, dict | list):
        return None, None

    def restore(cleaned: str) -> Any:
        value = json.loads(cleaned)
        if type(value) is not type(response):
            raise ValueError("sanitized output changed the tool output type")
        if isinstance(value, dict) and set(value) != set(response):
            raise ValueError("sanitized output changed the tool output keys")
        if isinstance(value, list) and len(value) != len(response):
            raise ValueError("sanitized output changed the tool output length")
        return value

    return json.dumps(response, ensure_ascii=False), restore


def create_claude_router(
    scheduler: Scheduler, *, allow_mode: AllowMode = "passthrough"
) -> APIRouter:
    """Build the FastAPI router serving Claude Code HTTP hooks.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.
    allow_mode : AllowMode
        How ``ALLOW`` verdicts are answered (see ``to_pre_tool_response``).

    Returns
    -------
    APIRouter
        Router exposing ``/hook/claude/pre-tool``, ``/hook/claude/post-tool`` and
        ``/hook/claude/user-prompt``.
    """
    router = APIRouter(prefix="/hook/claude", tags=["claude-code"])

    @router.post("/pre-tool")
    async def pre_tool(hook: ClaudeHookInput) -> dict[str, Any]:
        """Evaluate a ``PreToolUse`` hook and return the permission decision."""
        verdict = await scheduler.evaluate(to_gate_event(hook, "pre_action"))
        return to_pre_tool_response(verdict, allow_mode=allow_mode)

    @router.post("/post-tool")
    async def post_tool(hook: ClaudeHookInput) -> dict[str, Any]:
        """Record a ``PostToolUse`` hook; return a sanitized output when one was made.

        The scheduler runs ``result`` probes off the event loop (they may spawn
        subprocesses) and the opt-in ``output_sanitizer`` (``SPEC.md`` §26.7).
        """
        event = to_gate_event(hook, "post_action")
        text, restore = _output_codec(hook.tool_response)
        result = await scheduler.post_action(event, output_text=text, restore=restore)
        stopped = scheduler.human_stop(event.session_id)
        if stopped is not None:  # end the turn: the output was not reviewed (SPEC.md §29.3)
            return to_pre_tool_response(stopped, allow_mode=allow_mode)
        return to_post_tool_response(result)

    @router.post("/user-prompt")
    def user_prompt(hook: ClaudePromptInput) -> dict[str, Any]:
        """Admit a ``UserPromptSubmit`` prompt turn; the prompt always proceeds (``{}``)."""
        prompt = hook.prompt if isinstance(hook.prompt, str) else None
        scheduler.admit_prompt_turn(hook.session_id, prompt)
        return {}

    return router
