"""Cursor hook adapter (``.cursor/hooks.json``, ``SPEC.md`` §32.2).

``preToolUse`` covers every tool; ``beforeMCPExecution`` adds the MCP server's name, which
``preToolUse`` lacks. ``ask`` is not enforced for ``preToolUse``, so ``ASK`` denies.
"""

from __future__ import annotations

from typing import Any, Final

from fastapi import APIRouter
from pydantic import BaseModel

from gate.adapters import harness
from gate.models import GateEvent, HookStage
from gate.scheduler import Scheduler

__all__ = ["CURSOR_ACTOR", "CursorHook", "create_cursor_router", "to_gate_event"]

CURSOR_ACTOR: Final = "cursor"
_SHELL_EVENTS: Final = frozenset({"beforeShellExecution", "afterShellExecution"})
_MCP_EVENTS: Final = frozenset({"beforeMCPExecution", "afterMCPExecution"})
#: Cursor tool -> policy tool. A deletion changes a file, so ``Edit`` rules cover it.
_TOOLS: Final = {"Shell": "Bash", "Delete": "Edit"}
_MCP_PREFIX: Final = "MCP:"


class CursorHook(BaseModel):
    """Subset of the Cursor hook input consumed by GATE; the user's email is not read."""

    hook_event_name: str
    conversation_id: str | None = None
    cwd: str | None = None
    tool_name: str | None = None
    tool_input: Any = None
    tool_output: Any = None
    mcp_server_name: str | None = None
    command: str | None = None
    file_path: str | None = None
    output: Any = None
    result_json: Any = None
    prompt: Any = None


def _call(hook: CursorHook) -> tuple[str, dict[str, Any], Any]:
    """Return the policy's tool name and arguments, and the result."""
    if hook.hook_event_name in _SHELL_EVENTS:
        if hook.command is None:
            raise harness.unreadable("command")
        return "Bash", {"command": hook.command}, hook.output
    if hook.hook_event_name == "beforeReadFile":
        if hook.file_path is None:
            raise harness.unreadable("file_path")
        return "Read", {"file_path": hook.file_path}, None
    if not hook.tool_name:
        raise harness.unreadable("tool_name")
    payload = harness.arguments(hook.tool_input)
    tool = hook.tool_name.removeprefix(_MCP_PREFIX)
    if hook.hook_event_name in _MCP_EVENTS:
        return harness.mcp_action(hook.mcp_server_name, tool), payload, hook.result_json
    if tool != hook.tool_name:
        return harness.mcp_action(None, tool), payload, hook.tool_output
    return _TOOLS.get(tool, tool), payload, hook.tool_output


def to_gate_event(hook: CursorHook, stage: HookStage) -> GateEvent:
    """Normalize a Cursor hook payload into a ``GateEvent``.

    Parameters
    ----------
    hook : CursorHook
        Parsed hook payload.
    stage : HookStage
        ``pre_action`` or ``post_action``.

    Returns
    -------
    GateEvent
        Normalized event of the session ``cursor:<conversation_id>``.
    """
    action, payload, result = _call(hook)
    return GateEvent(
        session_id=harness.session("cursor", hook.conversation_id),
        hook_stage=stage,
        actor=CURSOR_ACTOR,
        action=action,
        payload=payload,
        scoped_context={"cwd": hook.cwd},
        result=harness.decoded(result) if stage == "post_action" else None,
    )


def create_cursor_router(scheduler: Scheduler) -> APIRouter:
    """Build the FastAPI router serving Cursor hooks.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.

    Returns
    -------
    APIRouter
        Router exposing ``/hook/cursor/pre-tool``, ``post-tool`` and ``prompt``.
    """
    router = APIRouter(prefix="/hook/cursor", tags=["cursor"])

    @router.post("/pre-tool")
    async def pre_tool(hook: CursorHook) -> dict[str, Any]:
        """Decide a tool call."""
        reason = await harness.decide(scheduler, [to_gate_event(hook, "pre_action")])
        if reason is None:
            return {"permission": "allow"}
        return {"permission": "deny", "user_message": reason, "agent_message": reason}

    @router.post("/post-tool")
    def post_tool(hook: CursorHook) -> dict[str, Any]:
        """Record a finished call (in a worker thread: probes may block)."""
        harness.record(scheduler, [to_gate_event(hook, "post_action")])
        return {}

    @router.post("/prompt")
    def prompt(hook: CursorHook) -> dict[str, Any]:
        """Admit a typed prompt; a stopped session does not take one."""
        session_id = harness.session("cursor", hook.conversation_id)
        reason = harness.halted(scheduler, session_id)
        if reason is not None:
            return {"continue": False, "user_message": reason}
        scheduler.admit_prompt_turn(
            session_id, hook.prompt if isinstance(hook.prompt, str) else None
        )
        return {"continue": True}

    return router
