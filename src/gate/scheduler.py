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

With ``max_repeated_denials`` set, the Loop Breaker also freezes a session that keeps retrying
the same blocked ``(action, rule_id)``, however many other calls it interleaves (``SPEC.md``
§26.6). An optional, opt-in ``output_sanitizer`` reviews untrusted ``post_action`` output before
the agent sees it (``post_action``, ``SPEC.md`` §26.7): it never clears taint labels, gives the
entities of a reviewed read the ``sanitized`` origin, and is audited as metadata only.

An optional, opt-in ``AskResolver`` may settle a composed ``ASK`` after both waves and before
the Loop Breaker (``SPEC.md`` §26.1). Only then does the scheduler keep the clean prompt text,
in a private store that no unit, the Blind Critic included, can reach.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import shlex
import threading
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final, Protocol, runtime_checkable
from urllib.parse import urlsplit

from gate.ask_resolver import (
    ASK_RESOLVER_GATE,
    MAX_CLEAN_PROMPT_CHARS,
    AskResolver,
    aggregate,
)
from gate.audit import (
    DECISION_PREDICATE_TYPE,
    IN_TOTO_STATEMENT_TYPE,
    DsseSigner,
    event_digest,
    hmac_hex,
    line_digest,
    resolve_hmac_key,
)
from gate.halt import (
    HUMAN_STOP_GATE,
    HUMAN_STOP_RULE,
    STOP_ALL_REASON,
    STOP_SESSION_REASON,
    ControlAction,
    HaltState,
    HaltStore,
    NothingToClearError,
    StopRecord,
    sanitize_operator,
    sanitize_reason,
)
from gate.identity import (
    ADMITTING_TIERS,
    DEFAULT_IDENTITY_KEYS,
    FREE_TEXT_KEYS,
    SANITIZED,
    UNTRUSTED,
    USER_NAMED_SOURCE,
    embedded_urls,
    identity_digest,
    prompt_digests,
    tier_rank,
)
from gate.models import (
    AskResolution,
    GateEvent,
    GateVerdict,
    PostActionLabels,
    ProvenanceEntry,
    SecurityContract,
    SessionState,
    Stage,
    SystemMetadata,
    TrustTier,
    ViewDecision,
)
from gate.sanitizer import SANITIZER_GATE, OutputSanitizer, SanitizeResult
from gate.targets import normalize_target, payload_path
from gate.trace import TraceBuffer
from gate.unit import GateUnit

LOOP_BREAKER_GATE: Final = "loop-breaker"
#: Rule ids of hard boundaries that shadow mode never relaxes (``SPEC.md`` §21.1).
BOUNDARY_RULES: Final = frozenset({"builtin:policy-lock", "builtin:self-protect", HUMAN_STOP_RULE})
_MAX_LINEAGE_NODES: Final = 16
_MAX_SANITIZED_LINKS: Final = 256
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


@dataclass(frozen=True)
class AuditReceipt:
    """One written ``audit.jsonl`` line (``SPEC.md`` §27.5).

    Attributes
    ----------
    statement : dict[str, Any]
        The in-toto statement (inside a DSSE envelope on disk when signed).
    seq : int
        Its 1-based position in the chain.
    entry_digest : str
        ``gate.audit.line_digest`` of the line as written: the next line's ``prev_digest``.
    """

    statement: dict[str, Any]
    seq: int
    entry_digest: str


@dataclass(frozen=True)
class SessionCounts:
    """Aggregate session numbers (``SPEC.md`` §27.4).

    Attributes
    ----------
    active : int
        Sessions held in memory (never evicted before a restart).
    tainted : int
        Sessions with at least one session-scope label.
    frozen : int
        Sessions whose next action would escalate: frozen by the Loop Breaker or stopped by a
        human, and during a global stop every session held in memory (``SPEC.md`` §29.6).
    """

    active: int
    tainted: int
    frozen: int


@runtime_checkable
class ReceiptRecorder(Protocol):
    """Optional recorder capability: learn which audit line attests a decision (§27.5)."""

    def record_receipt(self, event: GateEvent, verdict: GateVerdict, receipt: AuditReceipt) -> None:
        """Record one written audit receipt; implementations must not raise.

        Parameters
        ----------
        event : GateEvent
            Evaluated event.
        verdict : GateVerdict
            Final verdict.
        receipt : AuditReceipt
            The line written for it.
        """


@runtime_checkable
class ControlRecorder(Protocol):
    """Optional recorder capability: learn of human stops, resumes and unfreezes (§29.6)."""

    def record_control(
        self, action: ControlAction, session_id: str | None, receipt: AuditReceipt
    ) -> None:
        """Record one control action; implementations must not raise.

        Parameters
        ----------
        action : ControlAction
            What the operator did.
        session_id : str or None
            Affected session; ``None`` for all.
        receipt : AuditReceipt
            The line written for it.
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


@runtime_checkable
class RoutingKeyReporter(Protocol):
    """Optional unit capability: the identity keys the ``ASK`` resolver may route on (§26.1)."""

    def routing_keys(self, session_id: str) -> tuple[tuple[str, ...], frozenset[str]]:
        """Return identity-key patterns and free-text keys for ``session_id``.

        Parameters
        ----------
        session_id : str
            Session whose policy is consulted.

        Returns
        -------
        tuple[tuple[str, ...], frozenset[str]]
            Key patterns and lower-case free-text keys.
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


def _link_digests(cleaned_output: str) -> frozenset[str]:
    """Return the digests of the web links embedded in reviewed text (``SPEC.md`` §26.7).

    Whole-token digests miss links glued to other text (``[www.a.example](https://...)``,
    ``(https://a.example/x),``). Only text the ``output_sanitizer`` delivered is scanned, so a
    link inside a stripped span is never indexed. Bounded by ``_MAX_SANITIZED_LINKS``.
    """
    links = embedded_urls(cleaned_output)[:_MAX_SANITIZED_LINKS]
    return frozenset(identity_digest(link) for link in links)


def _as_text(result: Any) -> str:
    """Return a tool result as text for the ``output_sanitizer``."""
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, ensure_ascii=False, default=str)
    except (TypeError, ValueError):
        return str(result)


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
    system : SystemMetadata or None
        When given, every predicate carries it as ``system`` (``SPEC.md`` §27.3).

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
        system: SystemMetadata | None = None,
    ) -> None:
        self._system = None if system is None else system.model_dump(exclude_none=True)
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

    def record_sanitizer(
        self,
        event: GateEvent,
        result: SanitizeResult,
        *,
        backend: str,
        policy_version: str,
        duration_ms: float = 0.0,
        shadow: bool = False,
    ) -> dict[str, Any]:
        """Append a metadata-only attestation of one ``output_sanitizer`` review (§26.7).

        Only ``outcome``, ``backend``, ``modified`` and ``spans_removed`` are written; the
        raw output, the cleaned output and any stripped span never are.

        Parameters
        ----------
        event : GateEvent
            The ``post_action`` event.
        result : SanitizeResult
            The review result.
        backend : str
            Sanitizer backend name.
        policy_version : str
            Policy version.
        duration_ms : float
            Wall time of the review.
        shadow : bool
            Whether the daemon runs in shadow mode (the review was not delivered).

        Returns
        -------
        dict[str, Any]
            The statement that was written.
        """
        record = {
            "outcome": result.outcome,
            "backend": backend,
            "modified": result.modified,
            "spans_removed": result.spans_removed,
        }

        def build(key: bytes, seq: int, prev_digest: str | None) -> dict[str, Any]:
            statement = self._base_statement(event, key, seq, prev_digest)
            statement["predicate"].update(
                {
                    "gate": SANITIZER_GATE,
                    "decision": None,
                    "stage": None,
                    "reason": None,
                    "rule_id": None,
                    "policy_version": policy_version,
                    "duration_ms": float(duration_ms),
                    "shadow": shadow,
                    "output_sanitizer": record,
                }
            )
            return statement

        return self._append(build).statement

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
        return self.record_receipt(event, verdict, duration_ms=duration_ms).statement

    def record_receipt(
        self, event: GateEvent, verdict: GateVerdict, *, duration_ms: float = 0.0
    ) -> AuditReceipt:
        """Append an attestation like ``record`` and return its receipt (``SPEC.md`` §27.5).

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
        AuditReceipt
            The statement, its ``seq`` and the digest of the line as written.
        """
        return self._append(
            lambda key, seq, prev: self._statement(event, verdict, duration_ms, key, seq, prev)
        )

    def record_control(
        self,
        action: ControlAction,
        *,
        session_id: str | None,
        reason: str,
        operator: str,
        policy_sha256: str,
        policy_version: str,
    ) -> AuditReceipt:
        """Append an attestation of one human control action (``SPEC.md`` §29.5).

        Parameters
        ----------
        action : ControlAction
            ``human_stop``, ``human_resume`` or ``human_unfreeze``.
        session_id : str or None
            Affected session; ``None`` for all.
        reason : str
            Sanitized reason.
        operator : str
            Sanitized operator name.
        policy_sha256 : str
            Digest of the policy bytes in force.
        policy_version : str
            Policy version.

        Returns
        -------
        AuditReceipt
            The statement, its ``seq`` and the digest of the line as written.
        """
        scope = "all" if session_id is None else "session"
        subject = {"action": action, "session_id": session_id}
        subject |= {"reason": reason, "operator": operator}

        def build(key: bytes, seq: int, prev_digest: str | None) -> dict[str, Any]:
            canonical = json.dumps(subject, sort_keys=True, separators=(",", ":"))
            return {
                "_type": IN_TOTO_STATEMENT_TYPE,
                "subject": [
                    {
                        "name": f"{'*' if session_id is None else session_id}/{action}",
                        "digest": {"hmac-sha256": hmac_hex(key, canonical.encode("utf-8"))},
                    }
                ],
                "predicateType": DECISION_PREDICATE_TYPE,
                "predicate": {
                    "timestamp": datetime.now(UTC).isoformat(),
                    "session_id": session_id,
                    "hook_stage": None,
                    "actor": "human",
                    "action": action,
                    "target_summary": f"scope: {scope}",
                    "gate": HUMAN_STOP_GATE,
                    "decision": None,
                    "stage": None,
                    "reason": reason,
                    "rule_id": HUMAN_STOP_RULE,
                    "policy_version": policy_version,
                    "duration_ms": 0.0,
                    "shadow": False,
                    "human_control": {
                        "operator": operator,
                        "scope": scope,
                        "policy_sha256": policy_sha256,
                    },
                    "seq": seq,
                    "prev_digest": prev_digest,
                },
            }

        return self._append(build)

    def _append(self, build: Callable[[bytes, int, str | None], dict[str, Any]]) -> AuditReceipt:
        key = self._key()
        with self._lock:
            if self._chain is None:
                self._chain = self._load_chain()
            seq, prev_digest = self._chain[0] + 1, self._chain[1]
            statement = build(key, seq, prev_digest)
            if self._system is not None:
                statement["predicate"]["system"] = dict(self._system)
            line = json.dumps(statement, sort_keys=True, separators=(",", ":"))
            if self._signer is not None:
                envelope = self._signer.envelope(line.encode("utf-8"))
                line = json.dumps(envelope, sort_keys=True, separators=(",", ":"))
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            entry_digest = line_digest(line)
            self._chain = (seq, entry_digest)
        return AuditReceipt(statement=statement, seq=seq, entry_digest=entry_digest)

    @staticmethod
    def _base_statement(
        event: GateEvent, key: bytes, seq: int, prev_digest: str | None
    ) -> dict[str, Any]:
        return {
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
                "seq": seq,
                "prev_digest": prev_digest,
            },
        }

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
        if verdict.ask_resolver is not None:  # literals only (SPEC.md §26.1)
            statement["predicate"]["ask_resolver"] = verdict.ask_resolver.model_dump()
        return statement


@dataclass(frozen=True)
class PostActionResult:
    """Outcome of ``Scheduler.post_action`` (``SPEC.md`` §26.7).

    Attributes
    ----------
    entry : ProvenanceEntry
        The appended ledger entry.
    sanitizer : SanitizeResult or None
        The ``output_sanitizer`` result (``None`` when none is enabled or there is no output).
    output : Any
        What to deliver to the agent: the cleaned output when ``replaced``, else the raw one.
    replaced : bool
        Whether ``output`` replaces the raw output.
    """

    entry: ProvenanceEntry
    sanitizer: SanitizeResult | None
    output: Any
    replaced: bool


@dataclass(frozen=True)
class _Collected:
    """Labels, identities and tier the units derived from one completed action."""

    session: frozenset[str]
    resource: frozenset[str]
    identities: frozenset[str]
    parents: frozenset[int]
    tier: TrustTier | None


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
    max_repeated_denials : int or None
        Denials of the same ``(action, rule_id)`` over the session that trip the Loop Breaker
        (``SPEC.md`` §26.6); ``None`` (default) disables this ceiling.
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
    ask_resolver : AskResolver or None
        Opt-in two-view resolver of a composed ``ASK`` (``SPEC.md`` §26.1); inert unless its
        config is enabled.
    output_sanitizer : OutputSanitizer or None
        Opt-in ``post_action`` output sanitizer (``SPEC.md`` §26.7); inert unless its config is
        enabled.
    policy_sha256 : str
        Digest of the policy bytes, stamped on control receipts (``SPEC.md`` §29.5).

    Raises
    ------
    ValueError
        If no units are given, a unit lacks a config, ``max_denials < 1``, or
        ``max_repeated_denials`` is neither ``None`` nor an integer ``>= 1``.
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
        ask_resolver: AskResolver | None = None,
        max_repeated_denials: int | None = None,
        output_sanitizer: OutputSanitizer | None = None,
        policy_sha256: str = "",
    ) -> None:
        if not units:
            raise ValueError("Scheduler requires at least one GateUnit")
        missing = [unit.name for unit in units if unit.name not in unit_configs]
        if missing:
            raise ValueError(f"missing unit configs for: {missing}")
        if max_denials < 1:
            raise ValueError("max_denials must be >= 1")
        if max_repeated_denials is not None and (
            not isinstance(max_repeated_denials, int)
            or isinstance(max_repeated_denials, bool)
            or max_repeated_denials < 1
        ):
            raise ValueError("max_repeated_denials must be None or an integer >= 1")
        self._max_repeated_denials = max_repeated_denials
        enabled = output_sanitizer is not None and output_sanitizer.config.enabled
        self._output_sanitizer = output_sanitizer if enabled else None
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
        self._ask_resolver = ask_resolver if ask_resolver and ask_resolver.enabled else None
        # Clean prompt text per session, kept only for an enabled resolver (SPEC.md §26.1).
        self._clean_prompts: dict[str, str] = {}
        self._policy_sha256 = policy_sha256
        # Human stops (SPEC.md §29): an immutable value, replaced in one assignment, so an event
        # being evaluated never sees half of a change. The lock only orders the operators.
        self._halt = HaltState()
        self._halt_store: HaltStore | None = None
        self._halt_saved = False
        self._halt_lock = threading.Lock()

    @property
    def policy_version(self) -> str:
        """Policy version stamped on scheduler-made verdicts."""
        return self._policy_version

    @property
    def max_denials(self) -> int:
        """Consecutive denials that trip the Loop Breaker."""
        return self._max_denials

    @property
    def max_repeated_denials(self) -> int | None:
        """Per-``(action, rule_id)`` denial ceiling, or ``None`` (``SPEC.md`` §26.6)."""
        return self._max_repeated_denials

    @property
    def output_sanitizer(self) -> OutputSanitizer | None:
        """The enabled ``output_sanitizer``, if any (``SPEC.md`` §26.7)."""
        return self._output_sanitizer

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
        stopped = self.human_stop(event.session_id)
        if stopped is None:
            state = self._session(event.session_id)
        else:  # runs nothing, not even the creation of an unseen session
            state = self._sessions.get(event.session_id) or SessionState(event.session_id)
        lineage: dict[str, list[str]] = {}
        if stopped is not None:
            verdict = stopped
        elif state.frozen and not self._shadow:
            verdict = self._escalation(state)
        else:
            verdict, lineage = await self._run_waves(state, event)
            verdict = await self._resolve_ask(state, event, verdict)
            stopped = self.human_stop(event.session_id)  # it may have arrived meanwhile
            if stopped is not None:
                verdict = stopped
            elif self._shadow:
                verdict = self._apply_shadow(state, verdict, event.action)
            else:
                verdict = self._apply_loop_breaker(state, verdict, event.action)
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
        receipt: AuditReceipt | None = None
        if self._audit is not None:
            receipt = self._audit.record_receipt(event, verdict, duration_ms=duration_ms)
        if self._telemetry is not None:
            try:
                self._telemetry.record(event, verdict, duration_ms)
                if receipt is not None and isinstance(self._telemetry, ReceiptRecorder):
                    self._telemetry.record_receipt(event, verdict, receipt)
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

    def session_counts(self) -> SessionCounts:
        """Count active, tainted and frozen sessions (``SPEC.md`` §27.4).

        Works on snapshots, so a metric reader's thread may call it while events are evaluated.

        Returns
        -------
        SessionCounts
            Aggregate numbers only, never a session id.
        """
        states = list(self._sessions.values())
        halt = self._halt
        frozen = {s.session_id for s in states if s.frozen or halt.everything is not None}
        return SessionCounts(
            active=len(states),
            tainted=sum(
                1 for state in states if any(e.taint_flags for e in list(state.provenance))
            ),
            frozen=len(frozen | set(halt.sessions)),
        )

    # ----------------------------------------------------------------- human stops (§29)

    @property
    def halt(self) -> HaltState:
        """The human stops in force (read-only, ``SPEC.md`` §29.3)."""
        return self._halt

    @property
    def halt_saved(self) -> bool:
        """Whether the human stops in force would survive a restart (``SPEC.md`` §29.4)."""
        return self._halt_saved

    def attach_halt_store(self, store: HaltStore) -> None:
        """Load the saved human stops and keep later changes in ``store``.

        Parameters
        ----------
        store : HaltStore
            Where stops survive a restart.
        """
        with self._halt_lock:
            self._halt_store = store
            self._halt = store.load()
            self._halt_saved = True
        if self._halt.active:
            _LOG.warning(
                "human stop restored: all=%s sessions=%d",
                self._halt.everything is not None,
                len(self._halt.sessions),
            )

    def human_stop(self, session_id: str) -> GateVerdict | None:
        """Return the verdict of a human stop that covers a session, if there is one.

        Parameters
        ----------
        session_id : str
            Session identifier (it may be unknown).

        Returns
        -------
        GateVerdict or None
            An ``ESCALATE`` that no mode or policy relaxes; ``None`` when nothing is stopped.
        """
        halt = self._halt
        if halt.everything is not None:
            reason = STOP_ALL_REASON
        elif session_id in halt.sessions:
            reason = STOP_SESSION_REASON
        else:
            return None
        return GateVerdict(
            gate_name=HUMAN_STOP_GATE,
            decision="ESCALATE",
            stage="deterministic",
            reason=reason,
            policy_version=self._policy_version,
            rule_id=HUMAN_STOP_RULE,
        )

    def stop_all(self, *, reason: str, operator: str) -> AuditReceipt | None:
        """Stop every session, known or not, until ``resume`` (``SPEC.md`` §29.3).

        Parameters
        ----------
        reason : str
            Why (sanitized here).
        operator : str
            Who (sanitized here).

        Returns
        -------
        AuditReceipt or None
            The receipt; ``None`` if none could be written. The stop holds either way.

        Raises
        ------
        ValueError
            If the reason is empty.
        """
        return self._stop(None, reason, operator)

    def stop_session(self, session_id: str, *, reason: str, operator: str) -> AuditReceipt | None:
        """Stop one session, seen or not, until ``unfreeze_session`` (``SPEC.md`` §29.3).

        Parameters
        ----------
        session_id : str
            Session to stop.
        reason : str
            Why (sanitized here).
        operator : str
            Who (sanitized here).

        Returns
        -------
        AuditReceipt or None
            The receipt; ``None`` if none could be written. The stop holds either way.

        Raises
        ------
        ValueError
            If the reason is empty.
        """
        return self._stop(session_id, reason, operator)

    def resume(self, *, reason: str, operator: str) -> AuditReceipt | None:
        """Lift the global stop only; frozen sessions stay frozen (``SPEC.md`` §29.4).

        Parameters
        ----------
        reason : str
            Why (sanitized here).
        operator : str
            Who (sanitized here).

        Returns
        -------
        AuditReceipt or None
            The receipt; ``None`` without an audit sink.

        Raises
        ------
        NothingToClearError
            If there is no global stop.
        ValueError
            If the reason is empty.
        OSError
            If the receipt or the state cannot be written; everything stays stopped.
        """
        reason, operator = sanitize_reason(reason), sanitize_operator(operator)
        with self._halt_lock:
            if self._halt.everything is None:
                raise NothingToClearError("the agents are not halted")
            receipt = self._clear("human_resume", None, reason, operator)
        return receipt

    def unfreeze_session(
        self, session_id: str, *, reason: str, operator: str
    ) -> AuditReceipt | None:
        """Lift a human stop and a Loop Breaker freeze of one session (``SPEC.md`` §29.4).

        The denial counters restart; provenance, taint, allow counts and contracts are kept.

        Parameters
        ----------
        session_id : str
            Session to unfreeze.
        reason : str
            Why (sanitized here).
        operator : str
            Who (sanitized here).

        Returns
        -------
        AuditReceipt or None
            The receipt; ``None`` without an audit sink.

        Raises
        ------
        NothingToClearError
            If the session is not frozen.
        ValueError
            If the reason is empty.
        OSError
            If the receipt or the state cannot be written; the session stays frozen.
        """
        reason, operator = sanitize_reason(reason), sanitize_operator(operator)
        with self._halt_lock:
            state = self._sessions.get(session_id)
            frozen = state is not None and state.frozen
            if session_id not in self._halt.sessions and not frozen:
                raise NothingToClearError("the session is not frozen")
            receipt = self._clear("human_unfreeze", session_id, reason, operator)
            if state is not None:
                state.consecutive_denials = 0
                state.repeated_denials.clear()
                state.frozen_reason = None
                state.frozen = False
        return receipt

    def _stop(self, session_id: str | None, reason: str, operator: str) -> AuditReceipt | None:
        """Stop first, then save and attest: a failure to record never keeps agents running."""
        reason, operator = sanitize_reason(reason), sanitize_operator(operator)
        with self._halt_lock:
            self._halt = self._halt.with_stop(session_id, StopRecord.now(reason, operator))
            try:
                self._save_halt(self._halt)
            except OSError as exc:
                self._halt_saved = False
                _LOG.error("human stop is active but not saved (%s)", type(exc).__name__)
            try:
                receipt = self._attest("human_stop", session_id, reason, operator)
            except Exception as exc:  # the stop outranks its receipt
                _LOG.error("human stop is active but not audited (%s)", type(exc).__name__)
                receipt = None
        return receipt

    def _clear(
        self, action: ControlAction, session_id: str | None, reason: str, operator: str
    ) -> AuditReceipt | None:
        """Attest, save, and only then lift a stop; any failure leaves it in place.

        The receipt comes first: on a full disk nothing has changed when it fails.
        """
        cleared = self._halt.without(session_id)
        receipt = self._attest(action, session_id, reason, operator)
        try:
            self._save_halt(cleared)
        except OSError:
            try:  # correct the record: the line above did not take effect
                self._attest("human_stop", session_id, "not lifted: state not saved", operator)
            except Exception as exc:
                _LOG.error("audit: correction failed (%s)", type(exc).__name__)
            raise
        self._halt = cleared
        return receipt

    def _save_halt(self, halt: HaltState) -> None:
        if self._halt_store is not None:
            self._halt_store.save(halt)
            self._halt_saved = True

    def _attest(
        self, action: ControlAction, session_id: str | None, reason: str, operator: str
    ) -> AuditReceipt | None:
        _LOG.warning("%s scope=%s", action, "all" if session_id is None else "session")
        if self._audit is None:
            return None
        receipt = self._audit.record_control(
            action,
            session_id=session_id,
            reason=reason,
            operator=operator,
            policy_sha256=self._policy_sha256,
            policy_version=self._policy_version,
        )
        if isinstance(self._telemetry, ControlRecorder):
            try:
                self._telemetry.record_control(action, session_id, receipt)
            except Exception as exc:  # telemetry must never affect a control action
                _LOG.warning("telemetry: recorder failed (%s)", type(exc).__name__)
        return receipt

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
        self._record_clean_prompt(state, prompt)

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
        self._record_clean_prompt(state, prompt)

    def has_clean_prompt(self, session_id: str) -> bool:
        """Return whether clean prompt text is stored (``ASK`` resolver / sanitizer, §26).

        Parameters
        ----------
        session_id : str
            Session identifier.

        Returns
        -------
        bool
            ``True`` iff text is stored; the text itself is never returned.
        """
        return bool(self._clean_prompts.get(session_id))

    def _record_clean_prompt(self, state: SessionState, prompt: str | None) -> None:
        """Store bootstrap prompt text for an enabled resolver or sanitizer; clear it once stale.

        The ``ASK`` resolver (§26.1) judges against it and the ``output_sanitizer`` (§26.7) is
        anchored on it; no unit, the Blind Critic included, ever sees it.

        A turn arriving after any output that is neither ``prompt`` nor ``trusted_read`` closes
        the bootstrap window: it is never stored and it clears earlier text, so no later ``ASK``
        is ever judged against a stale prompt.
        """
        anchored = self._ask_resolver is not None or self._output_sanitizer is not None
        if not anchored or not isinstance(prompt, str) or not prompt.strip():
            return
        session_id = state.session_id
        if any(entry.trust_tier not in ADMITTING_TIERS for entry in state.provenance):
            self._clean_prompts.pop(session_id, None)
            return
        existing = self._clean_prompts.get(session_id)
        text = prompt.strip() if existing is None else f"{existing}\n\n{prompt.strip()}"
        self._clean_prompts[session_id] = text[:MAX_CLEAN_PROMPT_CHARS]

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
        return self._append_entry(state, event, self._collect(state, event))

    async def post_action(
        self,
        event: GateEvent,
        *,
        output_text: str | None = None,
        restore: Callable[[str], Any] | None = None,
    ) -> PostActionResult:
        """Record a completed action, running the opt-in ``output_sanitizer`` first (§26.7).

        Without an enabled sanitizer this is ``record_post_action``. With one, an output that a
        tagger marked untrusted (see ``only_untrusted_tools``) is reviewed before the agent
        sees it, unless the session or the output is confidential and the backend is remote.
        Taint labels always come from the raw output and are never cleared. A ``clean`` or
        ``sanitized`` review indexes the delivered output's entities with the ``sanitized``
        origin when the read was ``untrusted`` or ``user_named_source`` (``prompt`` and
        ``trusted_read`` are never lowered), plus the web links embedded in its free text; a
        skipped or failed one keeps the read's own tier,
        exactly as without a sanitizer. Each review is audited as metadata only. Only a caller
        that delivers ``output`` to the agent may use this method.

        Parameters
        ----------
        event : GateEvent
            Normalized ``post_action`` event (``result`` holds the raw output).
        output_text : str or None
            The output as the agent would see it (default: ``result`` as text).
        restore : Callable[[str], Any] or None
            Turns cleaned text back into the tool's output shape; raising keeps the raw output
            (``error``). Default: deliver the cleaned text.

        Returns
        -------
        PostActionResult
            The ledger entry, the sanitizer result and what to deliver.
        """
        state = self._session(event.session_id)
        raw = await asyncio.to_thread(self._collect, state, event)
        sanitizer = self._output_sanitizer
        stopped = self.human_stop(event.session_id) is not None  # no review (SPEC.md §29.3)
        if sanitizer is None or event.result is None or stopped:
            return PostActionResult(
                self._append_entry(state, event, raw), None, event.result, False
            )
        text = output_text if output_text is not None else _as_text(event.result)
        started = time.perf_counter()
        result, collected, output, replaced = await self._sanitize(
            sanitizer, state, event, raw, text, restore
        )
        entry = self._append_entry(state, event, collected)
        if self._audit is not None:
            try:
                self._audit.record_sanitizer(
                    event,
                    result,
                    backend=sanitizer.name,
                    policy_version=self._policy_version,
                    duration_ms=(time.perf_counter() - started) * 1000.0,
                    shadow=self._shadow,
                )
            except Exception as exc:  # the audit must never change what is delivered
                _LOG.warning("audit: sanitizer record failed (%s)", type(exc).__name__)
        return PostActionResult(entry, result, output, replaced)

    async def _sanitize(
        self,
        sanitizer: OutputSanitizer,
        state: SessionState,
        event: GateEvent,
        raw: _Collected,
        text: str,
        restore: Callable[[str], Any] | None,
    ) -> tuple[SanitizeResult, _Collected, Any, bool]:
        config = sanitizer.config
        labels = raw.session | raw.resource
        if config.only_untrusted_tools and not labels & set(config.untrusted_labels):
            return SanitizeResult.keep(text, "skipped_untagged"), raw, event.result, False
        held = set(labels) | set(state.taint_flags)
        for entry in state.provenance:
            held.update(entry.resource_labels)
        if sanitizer.remote and held & set(config.confidential_labels):
            return SanitizeResult.keep(text, "skipped_confidential"), raw, event.result, False
        try:
            result = await sanitizer.sanitize(
                event.action, text, user_prompt=self._clean_prompts.get(state.session_id)
            )
        except Exception as exc:  # plugins must not raise; fail safe if one does
            _LOG.warning("output_sanitizer failed (%s); keeping output.", type(exc).__name__)
            result = SanitizeResult.keep(text, "error")
        if result.outcome not in ("clean", "sanitized"):
            return result, raw, event.result, False
        output: Any = event.result
        if result.modified:
            try:
                output = restore(result.cleaned_output) if restore else result.cleaned_output
            except Exception as exc:  # cannot deliver it in the tool's shape: keep raw
                _LOG.warning("output_sanitizer: cannot restore output (%s).", type(exc).__name__)
                return SanitizeResult.keep(text, "error"), raw, event.result, False
        if self._shadow:  # shadow mode never changes what the agent sees, nor its origin
            return result, raw, event.result, False
        collected = raw
        if result.modified:
            cleaned_event = event.model_copy(update={"result": output})
            cleaned = await asyncio.to_thread(self._collect, state, cleaned_event)
            collected = _Collected(
                session=raw.session | cleaned.session,
                resource=raw.resource | cleaned.resource,
                identities=cleaned.identities,
                parents=raw.parents | cleaned.parents,
                tier=cleaned.tier,
            )
        if collected.tier in (UNTRUSTED, USER_NAMED_SOURCE):  # never prompt / trusted_read
            collected = _Collected(
                session=collected.session,
                resource=collected.resource,
                identities=collected.identities | _link_digests(result.cleaned_output),
                parents=collected.parents,
                tier=SANITIZED,
            )
        return result, collected, output, result.modified

    def _collect(self, state: SessionState, event: GateEvent) -> _Collected:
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
        return _Collected(
            session=frozenset(session),
            resource=frozenset(resource),
            identities=frozenset(identities),
            parents=frozenset(parents),
            tier=_strictest(tiers),
        )

    def _append_entry(
        self, state: SessionState, event: GateEvent, collected: _Collected
    ) -> ProvenanceEntry:
        node_id = len(state.provenance) + 1
        tier = collected.tier
        if tier is not None:
            for digest in collected.identities:
                _index(state, digest, node_id)
            if tier in ADMITTING_TIERS:
                state.admitted_digests = state.admitted_digests | collected.identities
        path = payload_path(event.payload)
        entry = ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action=event.action,
            target_summary=summarize_target(event),
            taint_flags=tuple(sorted(collected.session)),
            resource=None if path is None else normalize_target(path)[:_MAX_RESOURCE],
            resource_labels=tuple(sorted(collected.resource)) if path is not None else (),
            node_id=node_id,
            parent_nodes=tuple(sorted(collected.parents)),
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
        human = False  # require_human from any unit's ASK (SPEC.md §26.1)
        for unit, unit_event in prepared:
            try:
                verdict = await asyncio.to_thread(unit.check_deterministic, unit_event)
            except Exception as exc:  # fail closed on unit bugs
                return self._unit_failure(unit, "deterministic", exc)
            if verdict is None or verdict.decision == "ALLOW":
                continue
            if verdict.decision == "ASK":
                ask = ask or verdict
                human = human or verdict.require_human
                continue
            return verdict
        if ask is not None and human and not ask.require_human:
            ask = ask.model_copy(update={"require_human": True})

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

    async def _resolve_ask(
        self, state: SessionState, event: GateEvent, verdict: GateVerdict
    ) -> GateVerdict:
        """Let an enabled resolver settle a composed ``ASK`` (``SPEC.md`` §26.1); never raises."""
        resolver = self._ask_resolver
        if resolver is None or verdict.decision != "ASK":
            return verdict

        def kept(
            outcome: str, routing: ViewDecision | None = None, payload: ViewDecision | None = None
        ) -> GateVerdict:
            resolution = AskResolution.model_validate(
                {"outcome": outcome, "routing": routing, "payload": payload}
            )
            return verdict.model_copy(update={"ask_resolver": resolution})

        prompt = self._clean_prompts.get(state.session_id)
        if not prompt:
            return kept("skipped_no_prompt")
        held = set(state.taint_flags)
        for entry in state.provenance:
            held.update(entry.resource_labels)
        if held & resolver.confidential_labels:
            return kept("skipped_confidential")
        if verdict.require_human:
            return kept("skipped_require_human")
        identity_keys, free_text = self._routing_keys(state.session_id)
        try:
            routing, payload = await resolver.review(
                prompt,
                event.action,
                event.payload,
                identity_keys=identity_keys,
                free_text_keys=free_text,
            )
        except Exception as exc:  # fail safe: keep the ASK
            _LOG.warning("ASK resolver failed (%s); keeping ASK.", type(exc).__name__)
            return kept("ask", "error", "error")
        outcome = aggregate(routing, payload)
        if outcome == "ask":
            return kept("ask", routing, payload)
        resolution = AskResolution(outcome=outcome, routing=routing, payload=payload)
        rule = verdict.rule_id
        if outcome == "allow":
            reason = f"ASK resolver: both views ALLOW (rule '{rule}')."
        else:
            # Only the two fixed view decisions, never prompt or argument text (§26.1).
            views = f"routing={routing} payload={payload}"
            reason = f"ASK resolver: a view returned DENY (rule '{rule}'; {views})."
        return GateVerdict(
            gate_name=ASK_RESOLVER_GATE,
            decision="ALLOW" if outcome == "allow" else "DENY",
            stage="probabilistic",
            reason=reason,
            policy_version=verdict.policy_version,
            rule_id=rule,
            ask_resolver=resolution,
        )

    def _routing_keys(self, session_id: str) -> tuple[tuple[str, ...], frozenset[str]]:
        patterns: list[str] = []
        free_text: set[str] = set()
        for unit in self._units:
            if isinstance(unit, RoutingKeyReporter):
                keys, prose = unit.routing_keys(session_id)
                patterns.extend(key for key in keys if key not in patterns)
                free_text.update(prose)
        if not patterns:
            return DEFAULT_IDENTITY_KEYS, FREE_TEXT_KEYS
        return tuple(patterns), frozenset(free_text)

    def _repeat(self, state: SessionState, verdict: GateVerdict, action: str) -> int | None:
        """Count one more denial of ``(action, rule_id)``; ``None`` if the ceiling is off."""
        if self._max_repeated_denials is None:
            return None
        key = (action, verdict.rule_id or verdict.gate_name)
        count = state.repeated_denials.get(key, 0) + 1
        state.repeated_denials[key] = count
        return count

    def _trip_reason(self, state: SessionState, repeated: int | None) -> str | None:
        limit = self._max_repeated_denials
        if repeated is not None and limit is not None and repeated >= limit:
            return f"GATE Loop Breaker: {repeated} repeated blocked attempts of the same action."
        if state.consecutive_denials >= self._max_denials:
            return f"GATE Loop Breaker: {state.consecutive_denials} blocked security attempts."
        return None

    def _apply_loop_breaker(
        self, state: SessionState, verdict: GateVerdict, action: str
    ) -> GateVerdict:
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
        reason = self._trip_reason(state, self._repeat(state, verdict, action))
        if reason is None:
            return verdict
        state.frozen = True
        state.frozen_reason = f"{reason} Session frozen for human review."
        return self._escalation(state)

    def _apply_shadow(self, state: SessionState, verdict: GateVerdict, action: str) -> GateVerdict:
        """Record the true verdict unenforced; never freeze (``SPEC.md`` §21.1)."""
        if verdict.rule_id in BOUNDARY_RULES:  # hard boundary: enforced, outside the breaker
            return verdict
        if verdict.decision == "ALLOW":
            state.consecutive_denials = 0
            return verdict
        if verdict.decision == "DENY":
            state.consecutive_denials += 1
            tripped = self._trip_reason(state, self._repeat(state, verdict, action))
            if tripped is not None:
                reason = f"{tripped} Session would be frozen for human review (shadow mode)."
                state.consecutive_denials = 0
                state.repeated_denials.pop((action, verdict.rule_id or verdict.gate_name), None)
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
