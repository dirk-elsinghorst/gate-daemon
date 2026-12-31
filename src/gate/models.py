"""Transport-agnostic core data models for GATE.

Defines the immutable event/verdict/provenance records exchanged between
adapters, the scheduler, and Gate Units, the typed Security Contract frozen by
Gate 1 (``SPEC.md`` §12), plus the mutable per-session state owned by the
scheduler.
"""

from __future__ import annotations

from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from dataclasses import dataclass, field
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, model_validator

HookStage = Literal["pre_action", "post_action", "pre_response"]
Decision = Literal["ALLOW", "DENY", "ASK", "ESCALATE"]
Stage = Literal["deterministic", "probabilistic", "loop_breaker"]
#: Trust of a provenance node's output (``SPEC.md`` §14.6).
TrustTier = Literal[
    "prompt", "trusted_read", "user_named_source", "sanitized", "untrusted", "action"
]
#: Outcome of the opt-in two-view ``ASK`` resolver (``SPEC.md`` §26.1).
ResolverOutcome = Literal[
    "allow", "deny", "ask", "skipped_no_prompt", "skipped_confidential", "skipped_require_human"
]
#: One resolver view's answer, or ``"error"`` (timeout, HTTP, malformed reply).
ViewDecision = Literal["ALLOW", "ASK", "DENY", "error"]
#: A per-tool call cap: a strict ``int`` (no ``bool`` / ``str`` / ``float`` coercion), ``>= 1``.
CallCap = Annotated[int, Field(strict=True, ge=1)]


def _printable(value: str) -> str:
    if not value.isprintable() or not value.strip():
        raise ValueError("must be printable, non-blank text")
    return value


#: One line of descriptive metadata: 1-128 printable characters.
Label = Annotated[str, Field(min_length=1, max_length=128), AfterValidator(_printable)]


class SystemMetadata(BaseModel):
    """Optional, purely descriptive ``system:`` block of ``gate.yaml`` (``SPEC.md`` §27.3).

    It is copied to telemetry resource attributes and audit receipts and never influences a
    decision.

    Attributes
    ----------
    id : str
        Identifier of the governed AI system.
    role : str or None
        ``deployer`` or ``provider``.
    risk_tier : str or None
        Free-form risk label.
    owner : str or None
        Accountable team or person.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    id: Label
    role: Literal["deployer", "provider"] | None = None
    risk_tier: Label | None = None
    owner: Label | None = None

    @classmethod
    def from_config(cls, block: Any) -> SystemMetadata | None:
        """Validate the ``system:`` block of a parsed ``gate.yaml``.

        Parameters
        ----------
        block : Any
            The block, or ``None`` when absent.

        Returns
        -------
        SystemMetadata or None
            The validated metadata, or ``None`` without a block.

        Raises
        ------
        ValueError
            If the block is not a mapping, lacks ``id``, or has an unknown or invalid key.
        """
        if block is None:
            return None
        if not isinstance(block, Mapping):
            raise ValueError("system must be a mapping")
        return cls.model_validate(dict(block))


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
    node_id: int | None = None
    parent_nodes: tuple[int, ...] = ()
    trust_tier: TrustTier | None = None


class GateEvent(BaseModel):
    """Transport-agnostic action payload evaluated by Gate Units.

    ``result`` carries the raw output of a completed (``post_action``) action.
    It is held in memory for deterministic probes only and is never persisted.
    ``admitted_identities`` carries the session's admitted identity digests (keyed
    HMAC-SHA256, never raw values; ``SPEC.md`` §14), set by the scheduler.
    ``identity_nodes`` maps every indexed digest to its producing provenance nodes
    (``SPEC.md`` §14.6); node 0 is the clean prompt. ``tool_allow_counts`` is the scheduler's
    snapshot of the session's final ``ALLOW`` verdicts per tool (``SPEC.md`` §16.1).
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
    admitted_identities: frozenset[str] = frozenset()
    identity_nodes: Mapping[str, AbstractSet[int]] = Field(default_factory=dict)
    tool_allow_counts: Mapping[str, int] = Field(default_factory=dict)


class AskResolution(BaseModel):
    """Opaque, literals-only record of what the ``ASK`` resolver did (``SPEC.md`` §26.1).

    Attributes
    ----------
    outcome : ResolverOutcome
        ``allow`` / ``deny`` / ``ask`` after consensus, or why the resolver was skipped.
    routing : ViewDecision or None
        The routing / target view's answer; ``None`` when skipped.
    payload : ViewDecision or None
        The payload / action view's answer; ``None`` when skipped.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    outcome: ResolverOutcome
    routing: ViewDecision | None = None
    payload: ViewDecision | None = None


class GateVerdict(BaseModel):
    """Structured decision emitted by a Gate Unit or the Loop Breaker.

    ``require_human`` marks an ``ASK`` that only a human may settle; ``ask_resolver`` records
    what the opt-in ``ASK`` resolver did with a composed ``ASK`` (``SPEC.md`` §26.1).
    """

    model_config = ConfigDict(frozen=True)

    gate_name: str
    decision: Decision
    stage: Stage
    reason: str
    policy_version: str
    rule_id: str | None = None
    #: ``True`` iff this non-``ALLOW`` verdict was not enforced because of shadow mode (§21.1).
    shadow: bool = False
    #: ``True`` iff this ``ASK`` must reach a human (``require_human`` rule or a probe ``ASK``).
    require_human: bool = False
    ask_resolver: AskResolution | None = None


class SecurityContract(BaseModel):
    """Typed, free-text-free Security Contract for one session (``SPEC.md`` §12.1).

    Drafted by the Architect from the clean user prompt, validated and frozen by
    Gate 1, and enforced by Gate 2 Wave 1. It can only narrow the org policy.

    Attributes
    ----------
    allowed_tools : tuple[str, ...]
        Exact, case-sensitive tool names the session may call (non-empty).
    tool_constraints : dict[str, str]
        ``tool name -> CEL expression`` that must evaluate to ``true`` for the call to
        pass; every key must appear in ``allowed_tools``.
    max_calls : dict[str, int]
        ``tool name -> cap``: the session's final ``ALLOW`` count for the tool after which
        further calls are denied (``SPEC.md`` §16.1); every key must appear in
        ``allowed_tools`` and every cap is a strict ``int >= 1``.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    allowed_tools: tuple[str, ...]
    tool_constraints: dict[str, str] = Field(default_factory=dict)
    max_calls: dict[str, CallCap] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _check_shape(self) -> SecurityContract:
        if not self.allowed_tools:
            raise ValueError("allowed_tools must not be empty")
        if any(not tool for tool in self.allowed_tools):
            raise ValueError("allowed_tools entries must be non-empty tool names")
        for tool, expr in self.tool_constraints.items():
            if tool not in self.allowed_tools:
                raise ValueError(f"tool_constraints key {tool!r} is not in allowed_tools")
            if not expr.strip():
                raise ValueError(f"tool_constraints[{tool!r}] must be a non-empty CEL expression")
        for tool in self.max_calls:
            if tool not in self.allowed_tools:
                raise ValueError(f"max_calls key {tool!r} is not in allowed_tools")
        return self


@dataclass(frozen=True, slots=True)
class PostActionLabels:
    """Labels a unit derived from a completed action.

    Attributes
    ----------
    session : frozenset[str]
        Session-scope labels (stored as the ledger entry's ``taint_flags``).
    resource : frozenset[str]
        Resource-scope labels attached to the action's normalized path.
    identities : frozenset[str]
        Digests the action's output produced (``SPEC.md`` §14.3, §14.7); whether they are
        admitted follows from ``trust_tier``.
    trust_tier : TrustTier or None
        Trust of the action's output, or ``None`` when no unit tiers it.
    parent_nodes : frozenset[int]
        Provenance nodes the action's arguments came from.
    """

    session: frozenset[str] = frozenset()
    resource: frozenset[str] = frozenset()
    identities: frozenset[str] = frozenset()
    trust_tier: TrustTier | None = None
    parent_nodes: frozenset[int] = frozenset()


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
    identity_index : dict[str, frozenset[int]]
        Keyed digest -> producing provenance nodes (``SPEC.md`` §14.6); node 0 is the
        clean prompt. Never raw values. Values are immutable and replaced on update
        (copy-on-write), so a Wave 1 reader in a worker thread never sees a set change.
    prompt_admitted : bool
        Whether the clean user prompt has already been admitted.
    admitted_digests : frozenset[str]
        Digests indexed to a ``prompt`` or ``trusted_read`` node (maintained with the index,
        replaced on update like ``identity_index`` values).
    tool_allow_counts : dict[str, int]
        Final ``ALLOW`` verdicts per tool name (``SPEC.md`` §16.1); denied attempts never
        count.
    repeated_denials : dict[tuple[str, str], int]
        ``DENY`` verdicts per ``(action, rule_id or gate)`` over the whole session, for the
        optional ``max_repeated_denials`` ceiling (``SPEC.md`` §26.6); never reset by ``ALLOW``.
    """

    session_id: str
    provenance: list[ProvenanceEntry] = field(default_factory=list)
    consecutive_denials: int = 0
    frozen: bool = False
    frozen_reason: str | None = None
    identity_index: dict[str, frozenset[int]] = field(default_factory=dict)
    prompt_admitted: bool = False
    admitted_digests: frozenset[str] = frozenset()
    tool_allow_counts: dict[str, int] = field(default_factory=dict)
    repeated_denials: dict[tuple[str, str], int] = field(default_factory=dict)

    @property
    def admitted_identities(self) -> set[str]:
        """Digests with a ``prompt`` or ``trusted_read`` producing node (``SPEC.md`` §14.8).

        A derived view of ``identity_index``: node tiers never change, so the scheduler keeps
        ``admitted_digests`` up to date as it indexes nodes (no full scan per event).
        """
        return set(self.admitted_digests)

    @property
    def taint_flags(self) -> frozenset[str]:
        """Return the union of taint flags across the session ledger.

        Returns
        -------
        frozenset[str]
            All taint flags recorded so far in this session.
        """
        return frozenset(flag for entry in self.provenance for flag in entry.taint_flags)
