"""Two-Wave Scheduler, in-memory session store, Loop Breaker, and audit sink.

The scheduler owns all session state. For every ``pre_action`` event it
injects the session's metadata-only provenance trace, runs each unit's
``sanitize_input``, executes Wave 1 deterministic checks across all units
(off the event loop, since probes may spawn subprocesses), and unless a unit
denies runs Wave 2 critics concurrently. The final decision is the most
restrictive one (``DENY`` > ``ASK`` > ``ALLOW``). Consecutive denials trip the
Loop Breaker, which freezes the session; ``ASK`` is neutral. Each verdict is
appended to ``audit.jsonl`` as an in-toto Statement holding metadata only,
including ``duration_ms`` and ``rule_id``; its digests are keyed HMAC-SHA256 and,
when a signer is configured, each line is a signed DSSE envelope (``SPEC.md`` §19).
Every non-``ALLOW`` verdict is also logged (metadata only) on the ``gate.scheduler``
logger (``SPEC.md`` §9.2), and optionally exported as a metadata-only span.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import shlex
import threading
import time
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

from gate.audit import (
    DECISION_PREDICATE_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    DsseSigner,
    event_digest,
    hmac_hex,
    line_digest,
    resolve_hmac_key,
)
from gate.identity import ADMITTING_TIERS, prompt_digests, tier_rank
from gate.models import (
    GateEvent,
    GateVerdict,
    PostActionLabels,
    ProvenanceEntry,
    SecurityContract,
    SessionState,
    Stage,
    TrustTier,
)
from gate.targets import normalize_target, payload_path
from gate.trace import TraceBuffer
from gate.unit import GateUnit

LOOP_BREAKER_GATE: Final = "loop-breaker"
#: Rule ids of hard boundaries that shadow mode never relaxes (``SPEC.md`` §21.1).
BOUNDARY_RULES: Final = frozenset({"builtin:policy-lock", "builtin:self-protect"})
_MAX_LINEAGE_NODES: Final = 16
PROMPT_NODE: Final = 0
_MAX_SUMMARY: Final = 200
_MAX_RESOURCE: Final = 1024
_LOG: Final = logging.getLogger(__name__)


class DecisionRecorder(Protocol):
    """Receives every final decision (e.g. ``gate.telemetry.DecisionTelemetry``)."""

    def record(self, event: GateEvent, verdict: GateVerdict, duration_ms: float) -> None:
        """Record one decision; implementations must not raise.

        Parameters
        ----------
        event : GateEvent
            Evaluated event.
        verdict : GateVerdict
            Final verdict.
        duration_ms : float
            Wall time of the evaluation.
        """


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


@runtime_checkable
class LineageReporter(Protocol):
    """Optional unit capability: metadata-only node summaries per argument (§21.5)."""

    def arg_lineage(self, event: GateEvent) -> dict[str, list[str]]:
        """Return node summaries per top-level payload key.

        Parameters
        ----------
        event : GateEvent
            Sanitized, identity-enriched ``pre_action`` event.

        Returns
        -------
        dict[str, list[str]]
            Node summaries (never values) per key.
        """
        ...


@runtime_checkable
class ContractBinder(Protocol):
    """Optional unit capability: enforce a frozen Security Contract (``SPEC.md`` §12)."""

    def bind_security_contract(self, session_id: str, contract: SecurityContract) -> None:
        """Compile and freeze ``contract`` for ``session_id``.

        Parameters
        ----------
        session_id : str
            Session to narrow.
        contract : SecurityContract
            Contract drafted for the session.
        """
        ...


def _index(state: SessionState, digest: str, node_id: int) -> None:
    """Add ``node_id`` to a digest's producers by replacing its immutable node set.

    Units read the live index from a worker thread (``asyncio.to_thread``) while
    ``record_post_action`` may run on the event loop. Replacing a ``frozenset`` (a single
    dict item assignment) instead of mutating a ``set`` in place means a reader iterating a
    node set can never hit "set changed size during iteration".
    """
    state.identity_index[digest] = state.identity_index.get(digest, frozenset()) | {node_id}


def _strictest(tiers: Sequence[TrustTier]) -> TrustTier | None:
    """Return the least-trusted tier reported by the units, or ``None`` if none tiered."""
    strictest: TrustTier | None = None
    for tier in tiers:
        if strictest is None or tier_rank(tier) < tier_rank(strictest):
            strictest = tier
    return strictest


def _identity_context(state: SessionState) -> dict[str, Any]:
    """Return the ledger and digest index a unit sees for ``state`` (``SPEC.md`` §14.6)."""
    return {
        "provenance_trace": tuple(state.provenance),
        "admitted_identities": frozenset(state.admitted_digests),
        # Read-only live view (no per-event copy); units resolve only the digests they need.
        "identity_nodes": MappingProxyType(state.identity_index),
        # Snapshot: Wave 1 runs in a worker thread while the loop may record a later ALLOW.
        "tool_allow_counts": MappingProxyType(dict(state.tool_allow_counts)),
    }


def summarize_target(event: GateEvent, *, hmac_key: bytes | None = None) -> str:
    """Build a metadata-only summary of an action's target.

    Paths are kept (truncated); URLs lose their query and fragment; shell
    commands are reduced to the program name plus a content digest; any other
    payload is described by its key names only.

    Parameters
    ----------
    event : GateEvent
        Event whose payload is summarized.
    hmac_key : bytes or None
        Audit HMAC key; when given, the command digest is keyed
        (``"cmd hmac-sha256:..."``, ``SPEC.md`` §19.1) instead of a plain SHA-256.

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
        if hmac_key is not None:
            keyed = hmac_hex(hmac_key, command.encode())[:12]
            return f"{Path(program).name[:64]} (cmd hmac-sha256:{keyed})"
        digest = hashlib.sha256(command.encode()).hexdigest()[:12]
        return f"{Path(program).name[:64]} (cmd sha256:{digest})"
    keys = sorted(payload)
    return f"keys: {', '.join(keys)}"[:_MAX_SUMMARY] if keys else "(no target)"


class AuditSink:
    """Append-only JSONL writer of in-toto Statements (metadata only).

    Parameters
    ----------
    path : Path
        Location of ``audit.jsonl``; parent directories are created on demand.
    hmac_key : bytes or None
        Key of the subject and command digests (``SPEC.md`` §19.1); resolved with
        ``gate.audit.resolve_hmac_key`` on first use when ``None``.
    signer : DsseSigner or None
        When given, every line is a signed DSSE envelope around the statement.

    Notes
    -----
    Every predicate carries ``seq`` (1-based line number) and ``prev_digest`` (``None`` on
    line 1, else ``"sha256:<hex>"`` of the previous line as written), so signatures also cover
    each line's position (``SPEC.md`` §19.3). A sink opened on an existing file continues its
    chain.
    """

    def __init__(
        self,
        path: Path,
        *,
        hmac_key: bytes | None = None,
        signer: DsseSigner | None = None,
    ) -> None:
        self.path = path
        self._hmac_key = hmac_key
        self._signer = signer
        self._lock = threading.Lock()
        self._chain: tuple[int, str | None] | None = None  # (last seq, last line digest)

    def __repr__(self) -> str:
        """Describe the sink without its key."""
        return f"AuditSink(path={self.path!r}, signed={self._signer is not None})"

    def _load_chain(self) -> tuple[int, str | None]:
        """Return the existing file's line count and last-line digest (``(0, None)`` if new)."""
        count, last = 0, None
        try:
            with self.path.open(encoding="utf-8") as handle:
                for raw in handle:
                    line = raw.rstrip("\n")
                    if line:
                        count, last = count + 1, line
        except FileNotFoundError:
            return 0, None
        return count, None if last is None else line_digest(last)

    def _key(self) -> bytes:
        if self._hmac_key is None:
            self._hmac_key = resolve_hmac_key()
        return self._hmac_key

    def record(
        self, event: GateEvent, verdict: GateVerdict, *, duration_ms: float = 0.0
    ) -> dict[str, Any]:
        """Append an attestation for ``verdict`` on ``event``.

        The keyed subject digest binds the statement to the exact action without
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
            The statement that was written (inside a DSSE envelope when signed).
        """
        key = self._key()
        with self._lock:
            if self._chain is None:
                self._chain = self._load_chain()
            seq, prev_digest = self._chain[0] + 1, self._chain[1]
            statement = self._statement(event, verdict, duration_ms, key, seq, prev_digest)
            line = json.dumps(statement, sort_keys=True, separators=(",", ":"))
            if self._signer is not None:
                envelope = self._signer.envelope(line.encode("utf-8"))
                line = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            self._chain = (seq, line_digest(line))
        return statement

    @staticmethod
    def _statement(
        event: GateEvent,
        verdict: GateVerdict,
        duration_ms: float,
        key: bytes,
        seq: int,
        prev_digest: str | None,
    ) -> dict[str, Any]:
        statement: dict[str, Any] = {
            "_type": IN_TOTO_STATEMENT_TYPE,
            "subject": [
                {
                    "name": f"{event.session_id}/{event.action}",
                    "digest": {"hmac-sha256": event_digest(event, key)},
                }
            ],
            "predicateType": DECISION_PREDICATE_TYPE,
            "predicate": {
                "timestamp": datetime.now(UTC).isoformat(),
                "session_id": event.session_id,
                "hook_stage": event.hook_stage,
                "actor": event.actor,
                "action": event.action,
                "target_summary": summarize_target(event, hmac_key=key),
                "gate": verdict.gate_name,
                "decision": verdict.decision,
                "stage": verdict.stage,
                "reason": verdict.reason,
                "rule_id": verdict.rule_id,
                "policy_version": verdict.policy_version,
                "duration_ms": float(duration_ms),
                "shadow": verdict.shadow,
                "seq": seq,
                "prev_digest": prev_digest,
            },
        }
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
        ``audit.jsonl`` location; auditing is disabled when ``None`` (ignored when
        ``audit_sink`` is given).
    audit_sink : AuditSink or None
        Pre-built sink (keyed and optionally signed, ``SPEC.md`` §19).
    telemetry : DecisionRecorder or None
        Receives every final decision (``SPEC.md`` §19.4); its failures never change a
        verdict.
    shadow : bool
        Shadow mode (``SPEC.md`` §21.1): non-``ALLOW`` verdicts are evaluated, audited and
        traced but marked ``shadow`` (unenforced), except hard boundaries; sessions never
        freeze.
    trace : TraceBuffer or None
        Receives one metadata-only record per ``evaluate`` call (``SPEC.md`` §21.5).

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
        audit_sink: AuditSink | None = None,
        telemetry: DecisionRecorder | None = None,
        shadow: bool = False,
        trace: TraceBuffer | None = None,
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
        if audit_sink is None and audit_path is not None:
            audit_sink = AuditSink(audit_path)
        self._audit = audit_sink
        self._telemetry = telemetry
        self._shadow = bool(shadow)
        self._trace = trace
        self._sessions: dict[str, SessionState] = {}

    @property
    def policy_version(self) -> str:
        """Policy version stamped on scheduler-made verdicts."""
        return self._policy_version

    @property
    def shadow(self) -> bool:
        """Whether shadow mode is on (read-only, ``SPEC.md`` §21.1)."""
        return self._shadow

    @property
    def trace(self) -> TraceBuffer | None:
        """The live decision trace, if any (``SPEC.md`` §21.5)."""
        return self._trace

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
        lineage: dict[str, list[str]] = {}
        if state.frozen and not self._shadow:
            verdict = self._escalation(state)
        else:
            verdict, lineage = await self._run_waves(state, event)
            if self._shadow:
                verdict = self._apply_shadow(state, verdict)
            else:
                verdict = self._apply_loop_breaker(state, verdict)
        if verdict.decision == "ALLOW":
            counts = state.tool_allow_counts
            counts[event.action] = counts.get(event.action, 0) + 1
        if verdict.decision != "ALLOW":
            _LOG.log(
                logging.INFO if verdict.decision == "ASK" else logging.WARNING,
                "%s session=%s action=%s gate=%s rule_id=%s reason=%s%s",
                verdict.decision,
                event.session_id,
                event.action,
                verdict.gate_name,
                verdict.rule_id,
                verdict.reason,
                " shadow=true" if verdict.shadow else "",
            )
        duration_ms = (time.perf_counter() - started) * 1000.0
        if self._audit is not None:
            self._audit.record(event, verdict, duration_ms=duration_ms)
        if self._telemetry is not None:
            try:
                self._telemetry.record(event, verdict, duration_ms)
            except Exception as exc:  # telemetry must never affect a decision
                _LOG.warning("telemetry: recorder failed (%s)", type(exc).__name__)
        if self._trace is not None:
            try:
                labels = {flag for entry in state.provenance for flag in entry.taint_flags}
                self._trace.record(
                    session_id=event.session_id,
                    action=event.action,
                    verdict=verdict,
                    duration_ms=duration_ms,
                    labels=sorted(labels),
                    arg_lineage=lineage,
                )
            except Exception as exc:  # the trace must never affect a decision
                _LOG.warning("trace: record failed (%s)", type(exc).__name__)
        return verdict

    def session_state(self, session_id: str) -> SessionState | None:
        """Return a session's in-memory state, or ``None`` if the session is unknown.

        Parameters
        ----------
        session_id : str
            Session identifier.

        Returns
        -------
        SessionState or None
            The live state (ledger, Loop Breaker counters, admitted identity digests).
        """
        return self._sessions.get(session_id)

    def admit_user_prompt(self, session_id: str, prompt: str) -> None:
        """Admit the identities typed in the clean user prompt (``SPEC.md`` §14.3).

        Parameters
        ----------
        session_id : str
            Session to admit into (its units are bound first if needed).
        prompt : str
            The clean user prompt, before any tool has run.

        Raises
        ------
        ValueError
            If the session already has a ledger entry or a prompt was already admitted.
        """
        state = self._session(session_id)
        if state.provenance:
            raise ValueError(
                f"session {session_id!r} already ran tools; the user prompt can only be "
                "admitted before the first tool call"
            )
        if state.prompt_admitted:
            raise ValueError(f"the user prompt of session {session_id!r} was already admitted")
        digests = prompt_digests(prompt)
        for digest in digests:
            _index(state, digest, PROMPT_NODE)
        state.admitted_digests = state.admitted_digests | digests
        state.prompt_admitted = True

    def admit_prompt_turn(self, session_id: str, prompt: str | None) -> None:
        """Merge one live human prompt turn into node 0 (multi-turn safe, ``SPEC.md`` §20.3).

        Unlike ``admit_user_prompt`` this may run after tools ran and any number of times. It
        only adds digests to node ``0`` (tier ``prompt``) and the admitted view; the ledger,
        labels, call counts, Loop Breaker state and any frozen contract are untouched.

        Parameters
        ----------
        session_id : str
            Session to admit into (its units are bound first if needed).
        prompt : str or None
            The typed prompt; an empty, whitespace-only, ``None`` or non-string value admits
            nothing. The text is never logged or stored.
        """
        state = self._session(session_id)
        if not isinstance(prompt, str) or not prompt.strip():
            return
        digests = prompt_digests(prompt)
        for digest in digests:
            _index(state, digest, PROMPT_NODE)
        state.admitted_digests = state.admitted_digests | digests
        state.prompt_admitted = True

    def bind_security_contract(self, session_id: str, contract: SecurityContract) -> None:
        """Gate 1: freeze a Security Contract for a session before any tool has run.

        Parameters
        ----------
        session_id : str
            Session to narrow (its units are bound first if needed).
        contract : SecurityContract
            Contract drafted for the session; it can only narrow the org policy.

        Raises
        ------
        ValueError
            If the session already has a ledger entry, already has a contract, a constraint
            is not valid CEL, or no unit can enforce contracts.
        """
        state = self._session(session_id)
        if state.provenance:
            raise ValueError(
                f"session {session_id!r} already ran tools; a security contract can only be "
                "bound before the first tool call"
            )
        binders = [unit for unit in self._units if isinstance(unit, ContractBinder)]
        if not binders:
            raise ValueError("no gate unit can enforce a security contract")
        for unit in binders:
            unit.bind_security_contract(session_id, contract)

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
        enriched = event.model_copy(update=_identity_context(state))
        session: set[str] = set()
        resource: set[str] = set()
        identities: set[str] = set()
        parents: set[int] = set()
        tiers: list[TrustTier] = []
        for unit in self._units:
            if isinstance(unit, PostActionObserver):
                labels = unit.post_action_labels(unit.sanitize_input(enriched))
                session.update(labels.session)
                resource.update(labels.resource)
                identities.update(labels.identities)
                parents.update(labels.parent_nodes)
                if labels.trust_tier is not None:
                    tiers.append(labels.trust_tier)
        node_id = len(state.provenance) + 1
        tier = _strictest(tiers)
        if tier is not None:
            for digest in identities:
                _index(state, digest, node_id)
            if tier in ADMITTING_TIERS:
                state.admitted_digests = state.admitted_digests | identities
        path = payload_path(event.payload)
        entry = ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action=event.action,
            target_summary=summarize_target(event),
            taint_flags=tuple(sorted(session)),
            resource=None if path is None else normalize_target(path)[:_MAX_RESOURCE],
            resource_labels=tuple(sorted(resource)) if path is not None else (),
            node_id=node_id,
            parent_nodes=tuple(sorted(parents)),
            trust_tier=tier,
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

    async def _run_waves(
        self, state: SessionState, event: GateEvent
    ) -> tuple[GateVerdict, dict[str, list[str]]]:
        enriched = event.model_copy(update=_identity_context(state))
        prepared = [(unit, unit.sanitize_input(enriched)) for unit in self._units]
        lineage = self._lineage(prepared) if self._trace is not None else {}
        return await self._decide(prepared), lineage

    @staticmethod
    def _lineage(prepared: Sequence[tuple[GateUnit, GateEvent]]) -> dict[str, list[str]]:
        merged: dict[str, set[str]] = {}
        for unit, unit_event in prepared:
            if not isinstance(unit, LineageReporter):
                continue
            try:
                reported = unit.arg_lineage(unit_event)
            except Exception as exc:  # lineage is diagnostic only
                _LOG.warning("trace: arg_lineage failed (%s)", type(exc).__name__)
                continue
            for key, nodes in reported.items():
                merged.setdefault(str(key), set()).update(str(node) for node in nodes)
        return {key: sorted(nodes)[:_MAX_LINEAGE_NODES] for key, nodes in merged.items()}

    async def _decide(self, prepared: Sequence[tuple[GateUnit, GateEvent]]) -> GateVerdict:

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

    def _apply_shadow(self, state: SessionState, verdict: GateVerdict) -> GateVerdict:
        """Record the true verdict unenforced; never freeze (``SPEC.md`` §21.1)."""
        if verdict.rule_id in BOUNDARY_RULES:  # hard boundary: enforced, outside the breaker
            return verdict
        if verdict.decision == "ALLOW":
            state.consecutive_denials = 0
            return verdict
        if verdict.decision == "DENY":
            state.consecutive_denials += 1
            if state.consecutive_denials >= self._max_denials:
                reason = (
                    f"GATE Loop Breaker: {state.consecutive_denials} blocked security attempts. "
                    "Session would be frozen for human review (shadow mode)."
                )
                state.consecutive_denials = 0
                verdict = GateVerdict(
                    gate_name=LOOP_BREAKER_GATE,
                    decision="ESCALATE",
                    stage="loop_breaker",
                    reason=reason,
                    policy_version=self._policy_version,
                )
        return verdict.model_copy(update={"shadow": True})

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
