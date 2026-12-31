"""Google Antigravity hook adapter (``.agents/hooks.json``, ``SPEC.md`` §32.2).

A conversation and its subagents share one session (``rootConversationId``), so a subagent's
reads taint the whole task. Only a top-level conversation's ``lastUserInput`` is admitted as the
user's prompt: a subagent's was written by an agent.
"""

from __future__ import annotations

from typing import Any, Final

from fastapi import APIRouter
from pydantic import BaseModel, Field

from gate.adapters import harness
from gate.models import GateEvent, HookStage
from gate.scheduler import Scheduler

__all__ = [
    "ANTIGRAVITY_ACTOR",
    "AntigravityHook",
    "ToolCall",
    "create_antigravity_router",
    "to_gate_event",
]

ANTIGRAVITY_ACTOR: Final = "antigravity"
#: Tool -> policy tool and argument names.
_TOOLS: Final[dict[str, tuple[str, dict[str, str]]]] = {
    "run_command": ("Bash", {"CommandLine": "command"}),
    "read_file": ("Read", {"Path": "file_path"}),
    "write_file": ("Write", {"Path": "file_path", "Content": "content"}),
    "edit_file": (
        "Edit",
        {"Path": "file_path", "Target": "old_string", "Replacement": "new_string"},
    ),
    "search_web": ("WebSearch", {}),
}
_RESOURCE_TOOLS: Final = frozenset({"list_resources", "read_resource"})
#: Tools loaded eagerly are named ``mcp_<server>_<tool>``; where the server ends is unknown.
_EAGER_PREFIX: Final = "mcp_"


class ToolCall(BaseModel):
    """The ``toolCall`` object."""

    name: str = Field(min_length=1)
    args: Any = None


class AntigravityHook(BaseModel):
    """Subset of the Antigravity hook input consumed by GATE."""

    conversationId: str | None = None
    rootConversationId: str | None = None
    cwd: str | None = None
    toolCall: ToolCall | None = None
    result: Any = None
    error: Any = None
    lastUserInput: Any = None

    @property
    def session_id(self) -> str:
        """Session shared by a conversation and its subagents."""
        return harness.session("antigravity", self.rootConversationId or self.conversationId)


def _call(call: ToolCall) -> tuple[str, dict[str, Any]]:
    payload = harness.arguments(call.args)
    if call.name in _TOOLS:
        action, names = _TOOLS[call.name]
        return action, harness.renamed(payload, names)
    if call.name == "call_mcp_tool":
        server, tool = payload.get("ServerName"), payload.get("ToolName")
        if not isinstance(server, str) or not isinstance(tool, str):
            raise harness.unreadable("MCP tool name")
        return harness.mcp_action(server, tool), harness.arguments(payload.get("Arguments"))
    if call.name in _RESOURCE_TOOLS:
        server = payload.get("ServerName")
        return harness.mcp_action(server if isinstance(server, str) else None, call.name), payload
    if call.name.startswith(_EAGER_PREFIX) and not call.name.startswith("mcp__"):
        return f"mcp__{call.name.removeprefix(_EAGER_PREFIX)}", payload
    if call.name == "manage_task" and payload.get("Input"):  # typed into a running command
        return "Bash", harness.renamed(payload, {"Input": "command"})
    return call.name, payload


def to_gate_event(hook: AntigravityHook, stage: HookStage) -> GateEvent:
    """Normalize an Antigravity hook payload into a ``GateEvent``.

    Parameters
    ----------
    hook : AntigravityHook
        Parsed hook payload.
    stage : HookStage
        ``pre_action`` or ``post_action``.

    Returns
    -------
    GateEvent
        Normalized event of the session ``antigravity:<rootConversationId>``.
    """
    if hook.toolCall is None:
        raise harness.unreadable("toolCall")
    action, payload = _call(hook.toolCall)
    return GateEvent(
        session_id=hook.session_id,
        hook_stage=stage,
        actor=ANTIGRAVITY_ACTOR,
        action=action,
        payload=payload,
        scoped_context={"cwd": hook.cwd},
        result=(hook.result or hook.error) if stage == "post_action" else None,
    )


def create_antigravity_router(scheduler: Scheduler) -> APIRouter:
    """Build the FastAPI router serving Antigravity hooks.

    Parameters
    ----------
    scheduler : Scheduler
        Scheduler that evaluates events and owns session state.

    Returns
    -------
    APIRouter
        Router exposing ``/hook/antigravity/pre-tool``, ``post-tool`` and ``prompt``.
    """
    router = APIRouter(prefix="/hook/antigravity", tags=["antigravity"])

    @router.post("/pre-tool")
    async def pre_tool(hook: AntigravityHook) -> dict[str, Any]:
        """Decide a tool call; ``allow`` leaves Antigravity's own permission checks in place."""
        reason = await harness.decide(scheduler, [to_gate_event(hook, "pre_action")])
        return {"decision": "allow"} if reason is None else {"decision": "deny", "reason": reason}

    @router.post("/post-tool")
    def post_tool(hook: AntigravityHook) -> dict[str, Any]:
        """Record a finished call (in a worker thread: probes may block)."""
        harness.record(scheduler, [to_gate_event(hook, "post_action")])
        return {}

    @router.post("/prompt")
    def prompt(hook: AntigravityHook) -> dict[str, Any]:
        """Admit the prompt before a model call; end the turn of a stopped session."""
        reason = harness.halted(scheduler, hook.session_id)
        if reason is not None:
            steps = [{"errorMessage": {"userMessage": reason}}]
            return {"injectSteps": steps, "terminationBehavior": "terminate"}
        top_level = hook.conversationId is not None and (
            hook.conversationId == hook.rootConversationId
        )
        typed = hook.lastUserInput if isinstance(hook.lastUserInput, str) else None
        scheduler.admit_prompt_turn(hook.session_id, typed if top_level else None)
        return {}

    return router
