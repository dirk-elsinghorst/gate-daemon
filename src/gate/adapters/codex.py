"""OpenAI Codex CLI hook adapter (``.codex/hooks.json``, ``SPEC.md`` §32.2).

Codex already names its shell ``Bash`` and MCP tools ``mcp__<server>__<tool>``. ``apply_patch``
may change several files at once; each becomes one event. Codex rejects ``allow``, ``ask`` and
``continue`` in a ``PreToolUse`` reply, so the reply is ``{}`` or a deny.
"""

from __future__ import annotations

import re
from typing import Any, Final

from fastapi import APIRouter
from pydantic import BaseModel, Field

from gate.adapters import harness
from gate.models import GateEvent, HookStage
from gate.scheduler import Scheduler

__all__ = ["CODEX_ACTOR", "CodexHook", "create_codex_router", "patch_calls", "to_gate_events"]

CODEX_ACTOR: Final = "codex"
_SECTION: Final = re.compile(r"\s*\*\*\* (Add File|Update File|Delete File|Move to):\s*(.*\S)\s*")


class CodexHook(BaseModel):
    """Subset of the Codex hook input consumed by GATE."""

    session_id: str | None = None
    cwd: str | None = None
    tool_name: str = ""
    tool_input: Any = Field(default_factory=dict)
    tool_response: Any = None
    prompt: Any = None


def patch_calls(patch: str) -> list[tuple[str, dict[str, Any]]]:
    """Split an ``apply_patch`` text into one ``Write`` or ``Edit`` per path.

    Parameters
    ----------
    patch : str
        The patch.

    Returns
    -------
    list[tuple[str, dict[str, Any]]]
        Tool name and arguments. A move yields its old and its new path; a deletion is an
        ``Edit``. Empty if no file is named.
    """
    calls: list[tuple[str, dict[str, Any]]] = []
    bodies: list[list[str]] = []
    for line in patch.splitlines():
        header = _SECTION.fullmatch(line)
        if header is None:
            if bodies:
                bodies[-1].append(line)
            continue
        kind, path = header.groups()
        calls.append(("Write" if kind in ("Add File", "Move to") else "Edit", {"file_path": path}))
        bodies.append([])
    for (tool, payload), body in zip(calls, bodies, strict=True):
        added = "\n".join(line[1:] for line in body if line.startswith("+"))
        if tool == "Write":
            payload["content"] = added
        else:
            payload["old_string"] = "\n".join(line[1:] for line in body if line.startswith("-"))
            payload["new_string"] = added
    return calls


def to_gate_events(hook: CodexHook, stage: HookStage) -> list[GateEvent]:
    """Normalize a Codex hook payload.

    Parameters
    ----------
    hook : CodexHook
        Parsed hook payload.
    stage : HookStage
        ``pre_action`` or ``post_action``.

    Returns
    -------
    list[GateEvent]
        One event, or one per path of a patch, of the session ``codex:<session_id>``.
    """
    if not hook.tool_name:
        raise harness.unreadable("tool_name")
    payload = harness.arguments(hook.tool_input)
    calls = [(hook.tool_name, payload)]
    if hook.tool_name == "apply_patch":
        patch = payload.get("command")
        calls = patch_calls(patch) if isinstance(patch, str) else []
        if not calls:
            raise harness.unreadable("patch")
    return [
        GateEvent(
            session_id=harness.session("codex", hook.session_id),
            hook_stage=stage,
            actor=CODEX_ACTOR,
            action=action,
            payload=arguments,
            scoped_context={"cwd": hook.cwd},
            result=hook.tool_response if stage == "post_action" else None,
        )
        for action, arguments in calls
    ]


def _stop(reason: str) -> dict[str, Any]:
    return {"continue": False, "stopReason": reason}


def create_codex_router(scheduler: Scheduler) -> APIRouter:
    """Build the FastAPI router serving Codex hooks.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.

    Returns
    -------
    APIRouter
        Router exposing ``/hook/codex/pre-tool``, ``post-tool`` and ``prompt``.
    """
    router = APIRouter(prefix="/hook/codex", tags=["codex"])

    @router.post("/pre-tool")
    async def pre_tool(hook: CodexHook) -> dict[str, Any]:
        """Decide a tool call."""
        reason = await harness.decide(scheduler, to_gate_events(hook, "pre_action"))
        if reason is None:
            return {}
        decision = {"permissionDecision": "deny", "permissionDecisionReason": reason}
        return {"hookSpecificOutput": {"hookEventName": "PreToolUse", **decision}}

    @router.post("/post-tool")
    def post_tool(hook: CodexHook) -> dict[str, Any]:
        """Record a finished call (in a worker thread: probes may block)."""
        harness.record(scheduler, to_gate_events(hook, "post_action"))
        reason = harness.halted(scheduler, harness.session("codex", hook.session_id))
        return {} if reason is None else _stop(reason)

    @router.post("/prompt")
    def prompt(hook: CodexHook) -> dict[str, Any]:
        """Admit a typed prompt; a stopped session does not take one."""
        session_id = harness.session("codex", hook.session_id)
        reason = harness.halted(scheduler, session_id)
        if reason is not None:
            return _stop(reason)
        scheduler.admit_prompt_turn(
            session_id, hook.prompt if isinstance(hook.prompt, str) else None
        )
        return {}

    return router
