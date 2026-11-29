"""Abstract ``GateUnit`` plugin contract.

Every verification unit binds a policy per session, runs a deterministic
Wave 1 fast path, and optionally a probabilistic Wave 2 critic. Context
isolation for ``BLIND`` units is enforced structurally by this base class.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import Any, Literal, final

from gate.models import GateEvent, GateVerdict


class GateUnit(ABC):
    """Abstract base class for vertically aligned, modular GATE verification units.

    Each GateUnit encapsulates its own contract binding (`bind`), deterministic
    fast-path (`check_deterministic`), and optional probabilistic critic
    (`check_critic`). Context isolation for `BLIND` units is structurally
    enforced by the base class via the final `sanitize_input` method.

    Attributes
    ----------
    name : str
        Unique identifier for this Gate Unit (e.g., ``"security-gate"``).
    context_mode : Literal["BLIND", "SCOPED"]
        Context isolation mode. ``"BLIND"`` strips ``scoped_context`` prior to
        evaluation; ``"SCOPED"`` retains only domain-authorized context slices.
    policy_version : str
        Semantic version of the bound policy or contract.
    """

    name: str
    context_mode: Literal["BLIND", "SCOPED"]
    policy_version: str

    @final
    def sanitize_input(self, event: GateEvent) -> GateEvent:
        """Enforce structural context isolation before any check executes.

        Parameters
        ----------
        event : GateEvent
            Raw normalized event received from an adapter.

        Returns
        -------
        GateEvent
            Sanitized event with ``scoped_context`` forced to ``None`` when
            ``self.context_mode == "BLIND"``; otherwise returns ``event``
            unchanged.
        """
        if self.context_mode == "BLIND" and event.scoped_context is not None:
            return event.model_copy(update={"scoped_context": None})
        return event

    @abstractmethod
    def bind(self, session_id: str, config: Mapping[str, Any]) -> None:
        """Bind a static policy or synthesized contract to a session.

        Parameters
        ----------
        session_id : str
            Unique identifier for the active agent session.
        config : Mapping[str, Any]
            Unit-specific configuration or contract slice (e.g., from ``gate.yaml``).

        Raises
        ------
        ValueError
            If the configuration or contract fails schema or policy validation.
        """

    @abstractmethod
    def check_deterministic(self, event: GateEvent) -> GateVerdict | None:
        """Execute Wave 1 deterministic checks (1-5ms, zero LLM cost).

        Parameters
        ----------
        event : GateEvent
            Sanitized event produced by ``sanitize_input``.

        Returns
        -------
        GateVerdict or None
            A ``GateVerdict`` with ``decision="DENY"`` (or ``"ESCALATE"``) to
            fail fast, ``decision="ASK"`` to require human approval (Wave 2
            still runs and may tighten it to ``DENY``), or ``None`` if all
            deterministic rules pass and evaluation should proceed to Wave 2.
            Wave 1 never grants ``ALLOW``.
        """

    @abstractmethod
    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Execute Wave 2 probabilistic verification via a read-only critic.

        Invoked by the scheduler only when all Wave 1 deterministic checks
        across all active units return ``None``. Must never leak unhandled
        transport or parsing exceptions; fail closed by returning ``DENY``.

        Parameters
        ----------
        event : GateEvent
            Sanitized event produced by ``sanitize_input``.

        Returns
        -------
        GateVerdict
            Final probabilistic verdict (``"ALLOW"`` or ``"DENY"``) from the
            critic.
        """
