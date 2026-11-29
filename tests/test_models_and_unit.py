"""Contracts for the transport-agnostic core models and the ``GateUnit`` ABC."""

from __future__ import annotations

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Literal

import pytest
from pydantic import ValidationError

from gate.models import GateEvent, GateVerdict, ProvenanceEntry
from gate.unit import GateUnit
from tests.helpers import PROMPT_CANARY, make_event


class _StubUnit(GateUnit):
    """Minimal concrete ``GateUnit`` used to exercise base-class behavior."""

    def __init__(self, context_mode: Literal["BLIND", "SCOPED"]) -> None:
        self.name = "stub-gate"
        self.context_mode = context_mode
        self.policy_version = "0.1.0"

    def bind(self, session_id: str, config: Mapping[str, Any]) -> None:
        """Accept any configuration."""

    def check_deterministic(self, event: GateEvent) -> GateVerdict | None:
        """Pass every event to Wave 2."""
        return None

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Allow every event."""
        return GateVerdict(
            gate_name=self.name,
            decision="ALLOW",
            stage="probabilistic",
            reason="stub",
            policy_version=self.policy_version,
        )


def _entry() -> ProvenanceEntry:
    return ProvenanceEntry(
        timestamp=datetime.now(UTC),
        action="Read",
        target_summary="config/secrets.env",
        taint_flags=("SENSITIVE_READ",),
    )


def _verdict() -> GateVerdict:
    return GateVerdict(
        gate_name="security-gate",
        decision="DENY",
        stage="deterministic",
        reason="blocked",
        policy_version="0.1.0",
    )


# --------------------------------------------------------------------------- immutability


def test_provenance_entry_is_frozen() -> None:
    """Reject attribute assignment on ``ProvenanceEntry``."""
    entry = _entry()
    with pytest.raises(ValidationError):
        entry.taint_flags = ()  # type: ignore[misc]
    with pytest.raises(ValidationError):
        entry.action = "Bash"  # type: ignore[misc]


def test_gate_event_is_frozen() -> None:
    """Reject attribute assignment on ``GateEvent``."""
    event = make_event("Bash", {"command": "ls"}, scoped_context={"k": "v"})
    with pytest.raises(ValidationError):
        event.scoped_context = None  # type: ignore[misc]
    with pytest.raises(ValidationError):
        event.action = "Read"  # type: ignore[misc]


def test_gate_verdict_is_frozen() -> None:
    """Reject attribute assignment on ``GateVerdict``."""
    verdict = _verdict()
    with pytest.raises(ValidationError):
        verdict.decision = "ALLOW"  # type: ignore[misc]


def test_provenance_trace_is_an_immutable_tuple() -> None:
    """Store the provenance trace as a tuple, not a mutable list."""
    event = make_event("Read", provenance_trace=(_entry(),))
    assert isinstance(event.provenance_trace, tuple)
    assert isinstance(event.provenance_trace[0].taint_flags, tuple)


@pytest.mark.parametrize("decision", ["MAYBE", "allow", ""])
def test_gate_verdict_rejects_unknown_decision(decision: str) -> None:
    """Reject decisions outside ``ALLOW`` / ``DENY`` / ``ASK`` / ``ESCALATE``."""
    with pytest.raises(ValidationError):
        GateVerdict(
            gate_name="g",
            decision=decision,  # type: ignore[arg-type]
            stage="deterministic",
            reason="r",
            policy_version="0.1.0",
        )


@pytest.mark.parametrize("decision", ["ALLOW", "DENY", "ASK", "ESCALATE"])
def test_gate_verdict_accepts_v02_decisions(decision: str) -> None:
    """Accept the four v0.2.0 decisions, including ``ASK``."""
    verdict = GateVerdict(
        gate_name="g",
        decision=decision,  # type: ignore[arg-type]
        stage="deterministic",
        reason="r",
        policy_version="0.2.0",
    )
    assert verdict.decision == decision


def test_gate_verdict_rule_id_defaults_to_none() -> None:
    """Default ``rule_id`` to ``None`` and keep it when given."""
    assert _verdict().rule_id is None
    verdict = GateVerdict(
        gate_name="security-gate",
        decision="ASK",
        stage="deterministic",
        reason="r",
        policy_version="0.2.0",
        rule_id="rm-src-needs-approval",
    )
    assert verdict.rule_id == "rm-src-needs-approval"


def test_gate_event_result_defaults_to_none() -> None:
    """Default ``GateEvent.result`` to ``None`` and keep a provided action output."""
    assert make_event("Read").result is None
    event = make_event("Read", hook_stage="post_action", result={"content": "x"})
    assert event.result == {"content": "x"}


def test_provenance_entry_resource_fields() -> None:
    """Default ``resource`` to ``None`` and ``resource_labels`` to an empty tuple."""
    entry = _entry()
    assert entry.resource is None
    assert entry.resource_labels == ()
    labeled = ProvenanceEntry(
        timestamp=datetime.now(UTC),
        action="Read",
        target_summary="/repo/config.py",
        resource="/repo/config.py",
        resource_labels=("SECRET",),
    )
    assert labeled.resource_labels == ("SECRET",)


def test_gate_verdict_rejects_unknown_stage() -> None:
    """Reject stages outside the three defined evaluation stages."""
    with pytest.raises(ValidationError):
        GateVerdict(
            gate_name="g",
            decision="DENY",
            stage="heuristic",  # type: ignore[arg-type]
            reason="r",
            policy_version="0.1.0",
        )


def test_gate_event_rejects_unknown_hook_stage() -> None:
    """Reject hook stages outside the transport-agnostic lifecycle."""
    with pytest.raises(ValidationError):
        make_event("Read", hook_stage="PreToolUse")  # type: ignore[arg-type]


# --------------------------------------------------------------------------- GateUnit ABC


def test_gate_unit_is_abstract() -> None:
    """Prevent direct instantiation of the ``GateUnit`` ABC."""
    with pytest.raises(TypeError):
        GateUnit()  # type: ignore[abstract]


def test_sanitize_input_is_marked_final() -> None:
    """Mark ``sanitize_input`` with ``typing.final`` so subclasses cannot override it."""
    assert getattr(GateUnit.sanitize_input, "__final__", False) is True


def test_blind_unit_strips_scoped_context() -> None:
    """Force ``scoped_context`` to ``None`` for ``BLIND`` units."""
    unit = _StubUnit("BLIND")
    event = make_event("Bash", {"command": "ls"}, scoped_context={"user_prompt": PROMPT_CANARY})

    sanitized = unit.sanitize_input(event)

    assert sanitized.scoped_context is None
    assert PROMPT_CANARY not in sanitized.model_dump_json()
    assert sanitized.model_dump(exclude={"scoped_context"}) == event.model_dump(
        exclude={"scoped_context"}
    )


def test_blind_sanitization_does_not_mutate_original_event() -> None:
    """Return a copy instead of mutating the caller's event."""
    unit = _StubUnit("BLIND")
    event = make_event("Bash", scoped_context={"user_prompt": PROMPT_CANARY})

    unit.sanitize_input(event)

    assert event.scoped_context == {"user_prompt": PROMPT_CANARY}


def test_blind_unit_passes_event_without_context_through() -> None:
    """Leave events that already lack ``scoped_context`` untouched."""
    unit = _StubUnit("BLIND")
    event = make_event("Read", {"file_path": "README.md"})

    sanitized = unit.sanitize_input(event)

    assert sanitized.scoped_context is None
    assert sanitized == event


def test_scoped_unit_preserves_scoped_context() -> None:
    """Return the event unchanged for ``SCOPED`` units."""
    unit = _StubUnit("SCOPED")
    context = {"task": "billing-support", "allowed_paths": ["workspace/"]}
    event = make_event("Read", scoped_context=context)

    sanitized = unit.sanitize_input(event)

    assert sanitized is event
    assert sanitized.scoped_context == context
