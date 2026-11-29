"""Transport-agnostic core data models for GATE.

Defines the immutable event/verdict/provenance records exchanged between
adapters, the scheduler, and Gate Units, plus the mutable per-session state
owned by the scheduler.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

HookStage = Literal["pre_action", "post_action", "pre_response"]
Decision = Literal["ALLOW", "DENY", "ASK", "ESCALATE"]
Stage = Literal["deterministic", "probabilistic", "loop_breaker"]


class ProvenanceEntry(BaseModel):
    """Metadata-only record of a prior action in the session (zero raw text).

    ``taint_flags`` holds the session-scope labels the action earned;
    ``resource_labels`` are resource-scope labels attached to ``resource`` (the
    normalized path of a path-based action).
    """

    model_config = ConfigDict(frozen=True)

    timestamp: datetime
    action: str
    target_summary: str
    taint_flags: tuple[str, ...] = ()
    resource: str | None = None
    resource_labels: tuple[str, ...] = ()


class GateEvent(BaseModel):
    """Transport-agnostic action payload evaluated by Gate Units.

    ``result`` carries the raw output of a completed (``post_action``) action.
    It is held in memory for deterministic probes only and is never persisted.
    """

    model_config = ConfigDict(frozen=True)

    session_id: str
    hook_stage: HookStage
    actor: str
    action: str
    payload: dict[str, Any] = Field(default_factory=dict)
    provenance_trace: tuple[ProvenanceEntry, ...] = ()
    scoped_context: dict[str, Any] | None = None
    result: Any = None


class GateVerdict(BaseModel):
    """Structured decision emitted by a Gate Unit or the Loop Breaker."""

    model_config = ConfigDict(frozen=True)

    gate_name: str
    decision: Decision
    stage: Stage
    reason: str
    policy_version: str
    rule_id: str | None = None


@dataclass(frozen=True, slots=True)
class PostActionLabels:
    """Labels a unit derived from a completed action.

    Attributes
    ----------
    session : frozenset[str]
        Session-scope labels (stored as the ledger entry's ``taint_flags``).
    resource : frozenset[str]
        Resource-scope labels attached to the action's normalized path.
    """

    session: frozenset[str] = frozenset()
    resource: frozenset[str] = frozenset()


@dataclass
class SessionState:
    """Mutable in-memory state the scheduler keeps for one agent session.

    Attributes
    ----------
    session_id : str
        Unique identifier of the session.
    provenance : list[ProvenanceEntry]
        Append-only, metadata-only ledger of completed actions.
    consecutive_denials : int
        Number of ``DENY`` verdicts since the last ``ALLOW``.
    frozen : bool
        Whether the Loop Breaker has frozen the session for human review.
    frozen_reason : str or None
        Reason reported for every call once the session is frozen.
    """

    session_id: str
    provenance: list[ProvenanceEntry] = field(default_factory=list)
    consecutive_denials: int = 0
    frozen: bool = False
    frozen_reason: str | None = None

    @property
    def taint_flags(self) -> frozenset[str]:
        """Return the union of taint flags across the session ledger.

        Returns
        -------
        frozenset[str]
            All taint flags recorded so far in this session.
        """
        return frozenset(flag for entry in self.provenance for flag in entry.taint_flags)
