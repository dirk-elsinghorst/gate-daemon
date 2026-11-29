"""Two-Wave Scheduler, in-memory session store, Loop Breaker, and audit sink.

The scheduler owns all session state. For every ``pre_action`` event it
injects the session's metadata-only provenance trace, runs each unit's
``sanitize_input``, executes Wave 1 deterministic checks across all units
(off the event loop, since probes may spawn subprocesses), and unless a unit
denies runs Wave 2 critics concurrently. The final decision is the most
restrictive one (``DENY`` > ``ASK`` > ``ALLOW``). Consecutive denials trip the
Loop Breaker, which freezes the session; ``ASK`` is neutral. Each verdict is
appended to ``audit.jsonl`` as an in-toto Statement holding metadata only,
including ``duration_ms`` and ``rule_id``. Every non-``ALLOW`` verdict is also
logged (metadata only) on the ``gate.scheduler`` logger (``SPEC.md`` §9.2).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import shlex
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

from gate.models import (
    GateEvent,
    GateVerdict,
    PostActionLabels,
    ProvenanceEntry,
    SessionState,
    Stage,
)
from gate.targets import normalize_target, payload_path
from gate.unit import GateUnit

IN_TOTO_STATEMENT_TYPE: Final = "https://in-toto.io/Statement/v1"
VERDICT_PREDICATE_TYPE: Final = (
    "https://github.com/dirk-elsinghorst/gate-daemon/attestation/verdict/v0.1"
)
LOOP_BREAKER_GATE: Final = "loop-breaker"
_MAX_SUMMARY: Final = 200
_MAX_RESOURCE: Final = 1024
_LOG: Final = logging.getLogger(__name__)


@runtime_checkable
class PostActionObserver(Protocol):
    """Optional unit capability: derive labels from a completed action."""

    def post_action_labels(self, event: GateEvent) -> PostActionLabels:
        """Return session- and resource-scope labels for a ``post_action`` event.

        Parameters
        ----------
        event : GateEvent
            Sanitized post-action event.

        Returns
        -------
        PostActionLabels
            Labels to stamp on the provenance entry.
        """
        ...


def summarize_target(event: GateEvent) -> str:
    """Build a metadata-only summary of an action's target.

    Paths are kept (truncated); URLs lose their query and fragment; shell
    commands are reduced to the program name plus a content digest; any other
    payload is described by its key names only.

    Parameters
    ----------
    event : GateEvent
        Event whose payload is summarized.

    Returns
    -------
    str
        Summary that never contains raw file contents, command arguments, or
        tool output.
    """
    payload = event.payload
    path = payload_path(payload)
    if path is not None:
        return path[:_MAX_SUMMARY]
    url = payload.get("url")
    if isinstance(url, str):
        parts = urlsplit(url)
        return f"{parts.scheme}://{parts.netloc}{parts.path}"[:_MAX_SUMMARY]
    command = payload.get("command")
    if isinstance(command, str):
        try:
            program = shlex.split(command)[0] if command.strip() else ""
        except ValueError:
            program = command.split(maxsplit=1)[0] if command.strip() else ""
        digest = hashlib.sha256(command.encode()).hexdigest()[:12]
        return f"{Path(program).name[:64]} (cmd sha256:{digest})"
    keys = sorted(payload)
    return f"keys: {', '.join(keys)}"[:_MAX_SUMMARY] if keys else "(no target)"


def _event_digest(event: GateEvent) -> str:
    canonical = json.dumps(
        {
            "session_id": event.session_id,
            "hook_stage": event.hook_stage,
            "actor": event.actor,
            "action": event.action,
            "payload": event.payload,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode()).hexdigest()


class AuditSink:
    """Append-only JSONL writer of in-toto Statements (metadata only).

    Parameters
    ----------
    path : Path
        Location of ``audit.jsonl``; parent directories are created on demand.
    """

    def __init__(self, path: Path) -> None:
        self.path = path

    def record(
        self, event: GateEvent, verdict: GateVerdict, *, duration_ms: float = 0.0
    ) -> dict[str, Any]:
        """Append an attestation for ``verdict`` on ``event``.

        The subject digest binds the statement to the exact action without
        storing it; ``scoped_context``, ``result``, and raw payload values are
        never written.

        Parameters
        ----------
        event : GateEvent
            Evaluated event.
        verdict : GateVerdict
            Resulting verdict.
        duration_ms : float
            Wall time spent evaluating the event.

        Returns
        -------
        dict[str, Any]
            The statement that was written.
        """
        statement: dict[str, Any] = {
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [
                {
                    "name": f"{event.session_id}/{event.action}",
                    "digest": {"sha256": _event_digest(event)},
                }
            ],
            "predicateType": VERDICT_PREDICATE_TYPE,
            "predicate": {
                "timestamp": datetime.now(UTC).isoformat(),
                "session_id": event.session_id,
                "hook_stage": event.hook_stage,
                "actor": event.actor,
                "action": event.action,
                "target_summary": summarize_target(event),
                "gate": verdict.gate_name,
                "decision": verdict.decision,
                "stage": verdict.stage,
                "reason": verdict.reason,
                "rule_id": verdict.rule_id,
                "policy_version": verdict.policy_version,
                "duration_ms": float(duration_ms),
            },
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(statement, sort_keys=True, separators=(",", ":")) + "\n")
        return statement


class Scheduler:
    """Two-Wave Scheduler with per-session provenance and a Loop Breaker.

    Parameters
    ----------
    units : Sequence[GateUnit]
        Active Gate Units, evaluated in order during Wave 1.
    unit_configs : Mapping[str, Mapping[str, Any]]
        Per-unit configuration keyed by ``unit.name``, bound on session creation.
    max_denials : int
        Consecutive denials that trip the Loop Breaker.
    policy_version : str
        Version stamped on Loop Breaker verdicts.
    audit_path : Path or None
        ``audit.jsonl`` location; auditing is disabled when ``None``.

    Raises
    ------
    ValueError
        If no units are given, a unit lacks a config, or ``max_denials < 1``.
    """

    def __init__(
        self,
        *,
        units: Sequence[GateUnit],
        unit_configs: Mapping[str, Mapping[str, Any]],
        max_denials: int = 3,
        policy_version: str,
        audit_path: Path | None = None,
    ) -> None:
        if not units:
            raise ValueError("Scheduler requires at least one GateUnit")
        missing = [unit.name for unit in units if unit.name not in unit_configs]
        if missing:
            raise ValueError(f"missing unit configs for: {missing}")
        if max_denials < 1:
            raise ValueError("max_denials must be >= 1")
        self._units = tuple(units)
        self._unit_configs = unit_configs
        self._max_denials = max_denials
        self._policy_version = policy_version
        self._audit = AuditSink(audit_path) if audit_path is not None else None
        self._sessions: dict[str, SessionState] = {}

    async def evaluate(self, event: GateEvent) -> GateVerdict:
        """Evaluate a ``pre_action`` event through both waves and the Loop Breaker.

        Parameters
        ----------
        event : GateEvent
            Normalized event from an adapter; its ``provenance_trace`` is
            replaced by the session ledger.

        Returns
        -------
        GateVerdict
            Final verdict, also appended to the audit log; a non-``ALLOW``
            verdict is logged too (``WARNING``, or ``INFO`` for ``ASK``).
        """
        started = time.perf_counter()
        state = self._session(event.session_id)
        if state.frozen:
            verdict = self._escalation(state)
        else:
            verdict = self._apply_loop_breaker(state, await self._run_waves(state, event))
        if verdict.decision != "ALLOW":
            _LOG.log(
                logging.INFO if verdict.decision == "ASK" else logging.WARNING,
                "%s session=%s action=%s gate=%s rule_id=%s reason=%s",
                verdict.decision,
                event.session_id,
                event.action,
                verdict.gate_name,
                verdict.rule_id,
                verdict.reason,
            )
        if self._audit is not None:
            duration_ms = (time.perf_counter() - started) * 1000.0
            self._audit.record(event, verdict, duration_ms=duration_ms)
        return verdict

    def record_post_action(self, event: GateEvent) -> ProvenanceEntry:
        """Append a metadata-only ledger entry for a completed action (zero LLM calls).

        Parameters
        ----------
        event : GateEvent
            Normalized ``post_action`` event.

        Returns
        -------
        ProvenanceEntry
            The appended entry, including any labels units derived. The raw
            ``result`` is only shown to units and never stored.
        """
        state = self._session(event.session_id)
        enriched = event.model_copy(update={"provenance_trace": tuple(state.provenance)})
        session: set[str] = set()
        resource: set[str] = set()
        for unit in self._units:
            if isinstance(unit, PostActionObserver):
                labels = unit.post_action_labels(unit.sanitize_input(enriched))
                session.update(labels.session)
                resource.update(labels.resource)
        path = payload_path(event.payload)
        entry = ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action=event.action,
            target_summary=summarize_target(event),
            taint_flags=tuple(sorted(session)),
            resource=None if path is None else normalize_target(path)[:_MAX_RESOURCE],
            resource_labels=tuple(sorted(resource)) if path is not None else (),
        )
        state.provenance.append(entry)
        return entry

    def get_provenance(self, session_id: str) -> tuple[ProvenanceEntry, ...]:
        """Return the session's provenance ledger.

        Parameters
        ----------
        session_id : str
            Session to inspect.

        Returns
        -------
        tuple[ProvenanceEntry, ...]
            Ledger entries in order; empty for unknown sessions.
        """
        state = self._sessions.get(session_id)
        return tuple(state.provenance) if state is not None else ()

    def _session(self, session_id: str) -> SessionState:
        state = self._sessions.get(session_id)
        if state is None:
            for unit in self._units:
                unit.bind(session_id, self._unit_configs[unit.name])
            state = SessionState(session_id=session_id)
            self._sessions[session_id] = state
        return state

    async def _run_waves(self, state: SessionState, event: GateEvent) -> GateVerdict:
        enriched = event.model_copy(update={"provenance_trace": tuple(state.provenance)})
        prepared = [(unit, unit.sanitize_input(enriched)) for unit in self._units]

        ask: GateVerdict | None = None
        for unit, unit_event in prepared:
            try:
                verdict = await asyncio.to_thread(unit.check_deterministic, unit_event)
            except Exception as exc:  # fail closed on unit bugs
                return self._unit_failure(unit, "deterministic", exc)
            if verdict is None or verdict.decision == "ALLOW":
                continue
            if verdict.decision == "ASK":
                ask = ask or verdict
                continue
            return verdict

        results = await asyncio.gather(
            *(unit.check_critic(unit_event) for unit, unit_event in prepared),
            return_exceptions=True,
        )
        verdicts: list[GateVerdict] = []
        for (unit, _), result in zip(prepared, results, strict=True):
            if isinstance(result, GateVerdict):
                verdicts.append(result)
            elif isinstance(result, Exception):
                verdicts.append(self._unit_failure(unit, "probabilistic", result))
            else:
                raise result
        for verdict in verdicts:
            if verdict.decision not in ("ALLOW", "ASK"):
                return verdict
        for verdict in verdicts:
            if verdict.decision == "ASK":
                ask = ask or verdict
        return ask or verdicts[0]

    def _apply_loop_breaker(self, state: SessionState, verdict: GateVerdict) -> GateVerdict:
        if verdict.decision == "ALLOW":
            state.consecutive_denials = 0
            return verdict
        if verdict.decision == "ASK":  # neutral: neither counts nor resets
            return verdict
        if verdict.decision == "ESCALATE":
            state.frozen = True
            state.frozen_reason = verdict.reason
            return verdict
        state.consecutive_denials += 1
        if state.consecutive_denials < self._max_denials:
            return verdict
        state.frozen = True
        state.frozen_reason = (
            f"GATE Loop Breaker: {state.consecutive_denials} blocked security attempts. "
            "Session frozen for human review."
        )
        return self._escalation(state)

    def _escalation(self, state: SessionState) -> GateVerdict:
        return GateVerdict(
            gate_name=LOOP_BREAKER_GATE,
            decision="ESCALATE",
            stage="loop_breaker",
            reason=state.frozen_reason or "Session frozen for human review.",
            policy_version=self._policy_version,
        )

    def _unit_failure(self, unit: GateUnit, stage: Stage, exc: Exception) -> GateVerdict:
        return GateVerdict(
            gate_name=unit.name,
            decision="DENY",
            stage=stage,
            reason=f"Gate Unit error ({type(exc).__name__}); failing closed.",
            policy_version=unit.policy_version,
        )
